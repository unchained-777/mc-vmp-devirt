#include "vmp_internal.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <limits>
#include <vector>

namespace mcvmp {
namespace {

constexpr std::uint64_t kProbeCtx = 0x10000000ull;
constexpr std::uint64_t kProbeVip = 0x10001000ull;
constexpr std::uint64_t kProbeVStack = 0x10002000ull;
constexpr std::uint64_t kProbeVStackTop = kProbeVStack + 0x200;
constexpr std::uint64_t kProbeNStack = 0x10004000ull;
constexpr std::uint64_t kProbeNStackTop = kProbeNStack + 0x400;
constexpr std::uint64_t kProbeMem = 0x10006000ull;
constexpr int kProbeVipBytes = 32;
constexpr int kProbeMemSlots = 8;
constexpr int kRandomTrials = 16;

struct ClassifierRng {
    std::uint64_t state;
    explicit ClassifierRng(std::uint64_t seed) : state(seed ? seed : 0xA0761D6478BD642Full) {}
    std::uint64_t next() {
        std::uint64_t z = (state += 0x9E3779B97F4A7C15ull);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        return z ^ (z >> 31);
    }
};

struct ProbeInputs {
    std::uint64_t key = 0;
    std::uint64_t stack[4] = {};
    std::uint64_t ctx[16] = {};
    std::uint8_t vip_bytes[kProbeVipBytes] = {};
    std::uint64_t scratch[16] = {};
    std::uint64_t mem_values[kProbeMemSlots] = {};
    std::uint64_t rflags = 0x202;
};

struct Trial {
    bool ok = false;
    ProbeInputs in;
    EmuStop stop;
    std::uint64_t final_vip = 0;
    std::uint64_t final_vsp = 0;
    std::uint64_t final_key = 0;
    std::uint64_t final_stack[4] = {};
    std::uint64_t ctx_final[16] = {};
    std::vector<MemoryAccess> log;
};

std::string hex64(std::uint64_t value) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "0x%llX", static_cast<unsigned long long>(value));
    return buffer;
}

std::uint64_t combo_flags(int combo) {
    std::uint64_t f = 0x2;
    if (combo & 1) f |= kFlagCF;
    if (combo & 2) f |= kFlagPF;
    if (combo & 4) f |= kFlagZF;
    if (combo & 8) f |= kFlagSF;
    if (combo & 16) f |= kFlagOF;
    return f;
}

ProbeInputs random_inputs(ClassifierRng& rng) {
    ProbeInputs in;
    in.key = rng.next();
    for (std::uint64_t& v : in.stack) {
        v = rng.next();
    }
    for (std::uint64_t& v : in.ctx) {
        v = rng.next();
    }
    for (std::uint8_t& v : in.vip_bytes) {
        v = static_cast<std::uint8_t>(rng.next());
    }
    for (std::uint64_t& v : in.scratch) {
        v = rng.next();
    }
    for (std::uint64_t& v : in.mem_values) {
        v = rng.next();
    }
    return in;
}

bool overlaps(std::uint64_t addr, std::uint64_t size, std::uint64_t base, std::uint64_t region_size) {
    return addr < base + region_size && base < addr + size;
}

class ProbeHarness {
public:
    ProbeHarness(const PeImage& pe, const VmProfile& profile) : profile_(profile) {
        load_pe_into_memory(base_mem_, pe);
        base_mem_.log_accesses = false;
        image_base_ = pe.image_base;
        image_size_ = pe.size_of_image;
    }

    bool run(const ProbeInputs& in, std::uint64_t handler_va, Trial& out, std::string* error) const {
        out = Trial{};
        out.in = in;
        Emulator emu;
        emu.mem = base_mem_;
        emu.mem.log_accesses = false;
        emu.mem.log.clear();

        for (int slot = 0; slot < 16; ++slot) {
            emu.mem.write(kProbeCtx + static_cast<std::uint64_t>(slot) * 8, 8, in.ctx[slot]);
        }
        emu.mem.load_region(kProbeVip, in.vip_bytes, kProbeVipBytes);
        for (int i = 0; i < 4; ++i) {
            emu.mem.write(kProbeVStackTop + static_cast<std::uint64_t>(i) * 8, 8, in.stack[i]);
        }
        for (int i = 0; i < kProbeMemSlots; ++i) {
            emu.mem.write(kProbeMem + static_cast<std::uint64_t>(i) * 8, 8, in.mem_values[i]);
        }

        for (int reg = 0; reg < 16; ++reg) {
            emu.regs.gpr[reg] = in.scratch[reg];
        }
        emu.regs.gpr[profile_.reg_vip] = kProbeVip;
        emu.regs.gpr[profile_.reg_vsp] = kProbeVStackTop;
        emu.regs.gpr[profile_.reg_key] = in.key;
        emu.regs.gpr[profile_.reg_table] = profile_.table_va;
        emu.regs.gpr[profile_.reg_ctx] = kProbeCtx;
        emu.regs.gpr[REG_RSP] = kProbeNStackTop;
        emu.regs.rflags = in.rflags;
        emu.regs.rip = handler_va;

        emu.mem.log_accesses = true;
        emu.mem.log.clear();
        out.stop = emu.run(3000);
        out.log = std::move(emu.mem.log);
        if (out.stop.reason == EmuStop::Reason::Limit || out.stop.reason == EmuStop::Reason::Unsupported ||
            out.stop.reason == EmuStop::Reason::Halt || out.stop.reason == EmuStop::Reason::MemoryError ||
            out.stop.reason == EmuStop::Reason::DivError) {
            if (error != nullptr) {
                *error = "эмуляция обработчика " + hex64(handler_va) + " прервалась: " + out.stop.message;
            }
            return false;
        }
        out.final_vip = emu.regs.gpr[profile_.reg_vip];
        out.final_vsp = emu.regs.gpr[profile_.reg_vsp];
        out.final_key = emu.regs.gpr[profile_.reg_key];
        for (int i = 0; i < 4; ++i) {
            out.final_stack[i] = emu.mem.peek(out.final_vsp + static_cast<std::uint64_t>(i) * 8, 8);
        }
        for (int slot = 0; slot < 16; ++slot) {
            out.ctx_final[slot] = emu.mem.peek(kProbeCtx + static_cast<std::uint64_t>(slot) * 8, 8);
        }
        out.ok = true;
        return true;
    }

    bool is_internal(const MemoryAccess& access) const {
        const std::uint64_t addr = access.addr;
        const std::uint64_t size = access.size;
        if (overlaps(addr, size, kProbeCtx, 0x1000)) return true;
        if (overlaps(addr, size, kProbeVip, 0x1000)) return true;
        if (overlaps(addr, size, kProbeVStack, 0x1000)) return true;
        if (overlaps(addr, size, kProbeNStack, 0x1000)) return true;
        if (overlaps(addr, size, kProbeMem, 0x1000)) return true;
        if (overlaps(addr, size, image_base_, image_size_)) return true;
        return false;
    }

private:
    VmProfile profile_;
    Memory base_mem_;
    std::uint64_t image_base_ = 0;
    std::uint64_t image_size_ = 0;
};

std::uint64_t rotate_left64(std::uint64_t value, int rot) {
    rot &= 63;
    if (rot == 0) {
        return value;
    }
    return (value << rot) | (value >> (64 - rot));
}

std::uint64_t eval_binary(VmOp op, std::uint64_t a, std::uint64_t b) {
    switch (op) {
        case VmOp::Add64:
            return a + b;
        case VmOp::Add32:
            return static_cast<std::uint64_t>(static_cast<std::uint32_t>(a) + static_cast<std::uint32_t>(b));
        case VmOp::Nor64:
            return ~(a | b);
        case VmOp::Nor32:
            return static_cast<std::uint64_t>(static_cast<std::uint32_t>(~((static_cast<std::uint32_t>(a)) | (static_cast<std::uint32_t>(b)))));
        case VmOp::Nand64:
            return ~(a & b);
        case VmOp::Nand32:
            return static_cast<std::uint64_t>(static_cast<std::uint32_t>(~((static_cast<std::uint32_t>(a)) & (static_cast<std::uint32_t>(b)))));
        case VmOp::Shl64:
            return a << (b & 63);
        case VmOp::Shr64:
            return a >> (b & 63);
        case VmOp::Shl32:
            return static_cast<std::uint64_t>(static_cast<std::uint32_t>(static_cast<std::uint32_t>(a) << (static_cast<std::uint32_t>(b) & 31)));
        case VmOp::Shr32:
            return static_cast<std::uint64_t>(static_cast<std::uint32_t>(static_cast<std::uint32_t>(a) >> (static_cast<std::uint32_t>(b) & 31)));
        case VmOp::Mul64:
            return a * b;
        case VmOp::Mul32:
            return static_cast<std::uint64_t>(static_cast<std::uint32_t>(static_cast<std::uint32_t>(a) * static_cast<std::uint32_t>(b)));
        default:
            return 0;
    }
}

bool classify_impl(const ProbeHarness& harness, const VmProfile& profile, std::uint64_t handler_va, HandlerInfo& out,
                   std::string* error) {
    ClassifierRng rng(handler_va * 0x9E3779B97F4A7C15ull ^ 0xD1B54A32D192ED03ull);
    const int flags_slot = profile.flags_slot;

    std::vector<Trial> trials;
    trials.reserve(kRandomTrials);
    for (int i = 0; i < kRandomTrials; ++i) {
        Trial trial;
        std::string run_error;
        if (!harness.run(random_inputs(rng), handler_va, trial, &run_error)) {
            if (error != nullptr) {
                *error = run_error;
            }
            return false;
        }
        trials.push_back(std::move(trial));
    }

    bool all_ret = true;
    bool all_indirect = true;
    for (const Trial& t : trials) {
        all_ret = all_ret && t.stop.reason == EmuStop::Reason::Ret;
        all_indirect = all_indirect && t.stop.reason == EmuStop::Reason::IndirectJmp;
    }
    if (all_ret) {
        out = HandlerInfo{true, VmOp::VmExit, VmCond::E, OperandKind::None};
        return true;
    }
    if (!all_indirect) {
        if (error != nullptr) {
            *error = "обработчик " + hex64(handler_va) + " завершился неожиданно";
        }
        return false;
    }

    auto vip_delta = [](const Trial& t) -> std::int64_t {
        return static_cast<std::int64_t>(t.final_vip - kProbeVip);
    };
    auto vsp_delta = [](const Trial& t) -> std::int64_t {
        return static_cast<std::int64_t>(t.final_vsp - kProbeVStackTop);
    };
    auto ctx_unchanged = [&](const Trial& t) {
        for (int slot = 0; slot < 16; ++slot) {
            if (t.ctx_final[slot] != t.in.ctx[slot]) {
                return false;
            }
        }
        return true;
    };

    // ---------------------------------------------------------------- Jmp / Jcc
    bool all_dv8 = true;
    for (const Trial& t : trials) {
        all_dv8 = all_dv8 && vsp_delta(t) == 8;
    }
    if (all_dv8) {
        bool all_like_jcc = true;
        bool all_ctx_same = true;
        for (const Trial& t : trials) {
            const bool to_target = t.final_vip == t.in.stack[0];
            all_like_jcc = all_like_jcc && (to_target || vip_delta(t) == 1);
            all_ctx_same = all_ctx_same && ctx_unchanged(t);
        }
        if (all_ctx_same && all_like_jcc) {
            // Посев по всем 32 комбинациям CF/PF/ZF/SF/OF. Безусловный Jmp тоже
            // проходит сюда и распознаётся как «всегда переход».
            const std::uint64_t target = 0x0000000033330000ull + (rng.next() & 0xFF00ull) + 0x80ull;
            bool taken[32] = {};
            for (int combo = 0; combo < 32; ++combo) {
                ProbeInputs in = random_inputs(rng);
                in.ctx[flags_slot] = combo_flags(combo);
                in.stack[0] = target;
                in.stack[1] = rng.next();
                Trial trial;
                std::string run_error;
                if (!harness.run(in, handler_va, trial, &run_error)) {
                    if (error != nullptr) {
                        *error = run_error;
                    }
                    return false;
                }
                if (trial.stop.reason != EmuStop::Reason::IndirectJmp ||
                    (trial.final_vip != target && vip_delta(trial) != 1)) {
                    if (error != nullptr) {
                        *error = "Jcc-посев: неожиданное поведение обработчика " + hex64(handler_va);
                    }
                    return false;
                }
                taken[combo] = trial.final_vip == target;
            }
            std::vector<VmCond> matches;
            for (int cc = 0; cc < 16; ++cc) {
                bool ok = true;
                for (int combo = 0; combo < 32 && ok; ++combo) {
                    if (eval_condition(cc, combo_flags(combo)) != taken[combo]) {
                        ok = false;
                    }
                }
                if (ok) {
                    matches.push_back(static_cast<VmCond>(cc));
                }
            }
            if (matches.size() == 1) {
                out = HandlerInfo{true, VmOp::Jcc, matches[0], OperandKind::None};
                return true;
            }
            bool all_taken = true;
            for (int combo = 0; combo < 32; ++combo) {
                all_taken = all_taken && taken[combo];
            }
            if (matches.empty() && all_taken) {
                out = HandlerInfo{true, VmOp::Jmp, VmCond::E, OperandKind::None};
                return true;
            }
            if (error != nullptr) {
                *error = "не удалось определить условие Jcc для обработчика " + hex64(handler_va) + " (совпадений " +
                         std::to_string(matches.size()) + ")";
            }
            return false;
        }
    }

    // ---------------------------------------------------------------- WriteMem64
    {
        bool ok = true;
        for (const Trial& t : trials) {
            const MemoryAccess* write = nullptr;
            int write_count = 0;
            for (const MemoryAccess& access : t.log) {
                if (access.write && !harness.is_internal(access)) {
                    write = &access;
                    ++write_count;
                }
            }
            if (write_count != 1 || write == nullptr || write->addr != t.in.stack[0] ||
                write->value != t.in.stack[1] || vsp_delta(t) != 16 || vip_delta(t) != 1) {
                ok = false;
                break;
            }
        }
        if (ok) {
            out = HandlerInfo{true, VmOp::WriteMem64, VmCond::E, OperandKind::None};
            return true;
        }
    }

    // ---------------------------------------------------------------- ReadMem64
    {
        bool looks_read_mem = true;
        for (const Trial& t : trials) {
            bool found = false;
            for (const MemoryAccess& access : t.log) {
                if (!access.write && !harness.is_internal(access) && access.addr == t.in.stack[0] &&
                    access.value == t.final_stack[0]) {
                    found = true;
                    break;
                }
            }
            if (!found || vsp_delta(t) != 0 || vip_delta(t) != 1 || !ctx_unchanged(t)) {
                looks_read_mem = false;
                break;
            }
        }
        if (looks_read_mem) {
            bool dedicated_ok = true;
            for (int i = 0; i < kProbeMemSlots && dedicated_ok; ++i) {
                ProbeInputs in = random_inputs(rng);
                const std::uint64_t addr = kProbeMem + static_cast<std::uint64_t>(i) * 8;
                in.stack[0] = addr;
                Trial trial;
                std::string run_error;
                if (!harness.run(in, handler_va, trial, &run_error)) {
                    if (error != nullptr) {
                        *error = run_error;
                    }
                    return false;
                }
                bool found = false;
                for (const MemoryAccess& access : trial.log) {
                    if (!access.write && access.addr == addr && access.value == in.mem_values[i]) {
                        found = true;
                        break;
                    }
                }
                if (!found || trial.final_stack[0] != in.mem_values[i] || vsp_delta(trial) != 0) {
                    dedicated_ok = false;
                }
            }
            if (dedicated_ok) {
                out = HandlerInfo{true, VmOp::ReadMem64, VmCond::E, OperandKind::None};
                return true;
            }
        }
    }

    // ---------------------------------------------------------------- Стек / контекст / АЛУ
    // PopVSP меняет VSP на произвольное значение со стека, поэтому проверяется до
    // требования постоянного сдвига VSP.
    {
        bool all_pop_vsp = true;
        for (const Trial& t : trials) {
            all_pop_vsp = all_pop_vsp && t.final_vsp == t.in.stack[0] && vip_delta(t) == 1 && ctx_unchanged(t);
        }
        if (all_pop_vsp) {
            out = HandlerInfo{true, VmOp::PopVSP, VmCond::E, OperandKind::None};
            return true;
        }
    }

    const std::int64_t d_vsp = vsp_delta(trials[0]);
    for (const Trial& t : trials) {
        if (vsp_delta(t) != d_vsp) {
            if (error != nullptr) {
                *error = "обработчик " + hex64(handler_va) + ": непостоянный сдвиг VSP";
            }
            return false;
        }
    }

    if (d_vsp == -8) {
        // push-подобные операции
        const int vd = static_cast<int>(vip_delta(trials[0]));
        bool same_vd = true;
        for (const Trial& t : trials) {
            same_vd = same_vd && vip_delta(t) == vd;
        }
        if (!same_vd) {
            if (error != nullptr) {
                *error = "обработчик " + hex64(handler_va) + ": непоследовательный сдвиг VIP";
            }
            return false;
        }
        if (vd == 1) {
            bool all_vsp = true;
            bool all_flags = true;
            for (const Trial& t : trials) {
                all_vsp = all_vsp && t.final_stack[0] == kProbeVStackTop;
                all_flags = all_flags && t.final_stack[0] == t.in.ctx[flags_slot];
            }
            if (all_vsp) {
                out = HandlerInfo{true, VmOp::PushVSP, VmCond::E, OperandKind::None};
                return true;
            }
            if (all_flags) {
                out = HandlerInfo{true, VmOp::PushFlags, VmCond::E, OperandKind::None};
                return true;
            }
        }
        if (vd == 2) {
            const OperandKind kinds[2] = {OperandKind::Slot4XorKey, OperandKind::Slot4Plain};
            std::vector<std::pair<OperandKind, VmOp>> matches;
            for (OperandKind kind : kinds) {
                for (int width32 = 0; width32 < 2; ++width32) {
                    bool ok = true;
                    for (const Trial& t : trials) {
                        const int slot = internal::decode_slot_operand(kind, t.in.vip_bytes[1], t.in.key);
                        const std::uint64_t expected = width32 ? static_cast<std::uint64_t>(static_cast<std::uint32_t>(t.in.ctx[slot]))
                                                               : t.in.ctx[slot];
                        if (t.final_stack[0] != expected) {
                            ok = false;
                            break;
                        }
                    }
                    if (ok) {
                        matches.emplace_back(kind, width32 ? VmOp::PushReg32 : VmOp::PushReg64);
                    }
                }
            }
            if (matches.size() == 1) {
                out = HandlerInfo{true, matches[0].second, VmCond::E, matches[0].first};
                return true;
            }
        }
        const VmOp imm_op = vd == 9 ? VmOp::PushImm64 : (vd == 5 ? VmOp::PushImm32 : VmOp::VmExit);
        if (vd == 9 || vd == 5) {
            const OperandKind kinds[2] = {vd == 9 ? OperandKind::Imm64XorKey : OperandKind::Imm32XorKey,
                                          vd == 9 ? OperandKind::Imm64Plain : OperandKind::Imm32Plain};
            std::vector<OperandKind> matches;
            for (OperandKind kind : kinds) {
                bool ok = true;
                for (const Trial& t : trials) {
                    const std::uint64_t expected = internal::decode_imm_operand(kind, &t.in.vip_bytes[1], t.in.key);
                    if (t.final_stack[0] != expected) {
                        ok = false;
                        break;
                    }
                }
                if (ok) {
                    matches.push_back(kind);
                }
            }
            if (matches.size() == 1) {
                out = HandlerInfo{true, imm_op, VmCond::E, matches[0]};
                return true;
            }
        }
        if (error != nullptr) {
            *error = "не удалось классифицировать push-обработчик " + hex64(handler_va) + " (vd=" + std::to_string(vd) + ")";
        }
        return false;
    }

    if (d_vsp == 8) {
        // PopVSP?
        bool all_vsp_to_stack = true;
        bool all_pop_flags = true;
        bool all_vd1 = true;
        for (const Trial& t : trials) {
            all_vsp_to_stack = all_vsp_to_stack && t.final_vsp == t.in.stack[0];
            all_vd1 = all_vd1 && vip_delta(t) == 1;
            bool flags_written = t.ctx_final[flags_slot] == t.in.stack[0];
            bool others_same = true;
            for (int slot = 0; slot < 16; ++slot) {
                if (slot != flags_slot && t.ctx_final[slot] != t.in.ctx[slot]) {
                    others_same = false;
                }
            }
            all_pop_flags = all_pop_flags && flags_written && others_same;
        }
        if (all_vsp_to_stack && all_vd1) {
            out = HandlerInfo{true, VmOp::PopVSP, VmCond::E, OperandKind::None};
            return true;
        }
        if (all_pop_flags && all_vd1) {
            out = HandlerInfo{true, VmOp::PopFlags, VmCond::E, OperandKind::None};
            return true;
        }

        // PopReg?
        bool all_vd2 = true;
        for (const Trial& t : trials) {
            all_vd2 = all_vd2 && vip_delta(t) == 2;
        }
        if (all_vd2) {
            const OperandKind kinds[2] = {OperandKind::Slot4XorKey, OperandKind::Slot4Plain};
            std::vector<std::pair<OperandKind, VmOp>> matches;
            for (OperandKind kind : kinds) {
                for (int width32 = 0; width32 < 2; ++width32) {
                    bool ok = true;
                    for (const Trial& t : trials) {
                        const int slot = internal::decode_slot_operand(kind, t.in.vip_bytes[1], t.in.key);
                        if (slot < 0 || slot >= 16) {
                            ok = false;
                            break;
                        }
                        const std::uint64_t expected = width32 ? static_cast<std::uint64_t>(static_cast<std::uint32_t>(t.in.stack[0]))
                                                               : t.in.stack[0];
                        if (t.ctx_final[slot] != expected) {
                            ok = false;
                            break;
                        }
                        for (int other = 0; other < 16; ++other) {
                            if (other != slot && t.ctx_final[other] != t.in.ctx[other]) {
                                ok = false;
                                break;
                            }
                        }
                        if (!ok) {
                            break;
                        }
                    }
                    if (ok) {
                        matches.emplace_back(kind, width32 ? VmOp::PopReg32 : VmOp::PopReg64);
                    }
                }
            }
            if (matches.size() == 1) {
                out = HandlerInfo{true, matches[0].second, VmCond::E, matches[0].first};
                return true;
            }
        }

        // Бинарные операции: 2 pop + 1 push.
        const VmOp candidates[] = {VmOp::Add64,  VmOp::Add32,  VmOp::Nor64,  VmOp::Nor32, VmOp::Nand64,
                                   VmOp::Nand32, VmOp::Shl64,  VmOp::Shr64,  VmOp::Shl32, VmOp::Shr32,
                                   VmOp::Mul64,  VmOp::Mul32};
        bool all_vd1_bin = true;
        for (const Trial& t : trials) {
            all_vd1_bin = all_vd1_bin && vip_delta(t) == 1;
        }
        if (all_vd1_bin) {
            std::vector<VmOp> matches;
            for (VmOp op : candidates) {
                bool ok = true;
                for (const Trial& t : trials) {
                    const std::uint64_t a = t.in.stack[0];
                    const std::uint64_t b = t.in.stack[1];
                    if (t.final_stack[0] != eval_binary(op, a, b)) {
                        ok = false;
                        break;
                    }
                }
                if (ok) {
                    matches.push_back(op);
                }
            }
            if (matches.size() == 1) {
                out = HandlerInfo{true, matches[0], VmCond::E, OperandKind::None};
                return true;
            }
            if (error != nullptr) {
                *error = "бинарный обработчик " + hex64(handler_va) + ": совпадений " + std::to_string(matches.size());
            }
            return false;
        }
    }

    if (d_vsp == 0) {
        // vSetKey64: не трогает стек/контекст/память, сдвигает VIP на 9 и
        // перезаписывает KEY открытым imm64 (независимо от входного ключа).
        // После диспетчера KEY = rol64(imm, rot) ^ байт_следующего_опкода.
        bool setkey_shape = true;
        for (const Trial& t : trials) {
            bool external = false;
            for (const MemoryAccess& access : t.log) {
                if (!harness.is_internal(access)) {
                    external = true;
                    break;
                }
            }
            if (vip_delta(t) != 9 || !ctx_unchanged(t) || external) {
                setkey_shape = false;
                break;
            }
        }
        if (setkey_shape) {
            int matched_rot = -1;
            bool ambiguous = false;
            for (int rot = 0; rot < 64; ++rot) {
                bool ok = true;
                for (const Trial& t : trials) {
                    std::uint64_t raw = 0;
                    for (int i = 0; i < 8; ++i) {
                        raw |= static_cast<std::uint64_t>(t.in.vip_bytes[1 + i]) << (8 * i);
                    }
                    const std::uint64_t next_byte = t.in.vip_bytes[9];
                    if (t.final_key != (rotate_left64(raw, rot) ^ next_byte)) {
                        ok = false;
                        break;
                    }
                }
                if (ok) {
                    if (matched_rot == -1) {
                        matched_rot = rot;
                    } else {
                        ambiguous = true;
                    }
                }
            }
            if (matched_rot >= 0 && !ambiguous) {
                bool key_independent = true;
                for (int pair = 0; pair < 2 && key_independent; ++pair) {
                    ProbeInputs in1 = random_inputs(rng);
                    ProbeInputs in2 = in1;
                    in2.key = in1.key ^ (0x9E3779B97F4A7C15ull + static_cast<std::uint64_t>(pair) * 0x101ull);
                    Trial t1;
                    Trial t2;
                    std::string run_error;
                    if (!harness.run(in1, handler_va, t1, &run_error) || !harness.run(in2, handler_va, t2, &run_error)) {
                        if (error != nullptr) {
                            *error = run_error;
                        }
                        return false;
                    }
                    if (t1.stop.reason != EmuStop::Reason::IndirectJmp ||
                        t2.stop.reason != EmuStop::Reason::IndirectJmp || t1.final_key != t2.final_key) {
                        key_independent = false;
                    }
                }
                if (key_independent) {
                    out = HandlerInfo{true, VmOp::SetKey64, VmCond::E, OperandKind::Imm64Plain};
                    return true;
                }
            }
        }

        // Деление: 2 pop (делимое, делитель) + 2 push (частное наверху, остаток ниже).
        bool all_ok = true;
        for (const Trial& t : trials) {
            all_ok = all_ok && vip_delta(t) == 1 && ctx_unchanged(t);
        }
        if (all_ok) {
            std::vector<VmOp> matches;
            for (VmOp op : {VmOp::Div64, VmOp::Idiv64}) {
                bool ok = true;
                for (const Trial& t : trials) {
                    const std::uint64_t a = t.in.stack[0];
                    const std::uint64_t b = t.in.stack[1];
                    std::uint64_t q = 0;
                    std::uint64_t r = 0;
                    if (op == VmOp::Div64) {
                        if (b != 0) {
                            q = a / b;
                            r = a % b;
                        }
                    } else {
                        const std::int64_t sa = static_cast<std::int64_t>(a);
                        const std::int64_t sb = static_cast<std::int64_t>(b);
                        if (sb != 0 && !(sa == std::numeric_limits<std::int64_t>::min() && sb == -1)) {
                            q = static_cast<std::uint64_t>(sa / sb);
                            r = static_cast<std::uint64_t>(sa % sb);
                        }
                    }
                    if (t.final_stack[0] != q || t.final_stack[1] != r) {
                        ok = false;
                        break;
                    }
                }
                if (ok) {
                    matches.push_back(op);
                }
            }
            if (matches.size() == 1) {
                out = HandlerInfo{true, matches[0], VmCond::E, OperandKind::None};
                return true;
            }
        }
    }

    if (d_vsp == 16) {
        // Двойные сдвиги: 3 pop (count, src, dest) + 1 push.
        bool all_ok = true;
        for (const Trial& t : trials) {
            all_ok = all_ok && vip_delta(t) == 1;
        }
        if (all_ok) {
            std::vector<VmOp> matches;
            for (VmOp op : {VmOp::Shld64, VmOp::Shrd64}) {
                bool ok = true;
                for (const Trial& t : trials) {
                    const std::uint64_t count = t.in.stack[0] & 63;
                    const std::uint64_t src = t.in.stack[1];
                    const std::uint64_t dest = t.in.stack[2];
                    std::uint64_t expected = dest;
                    if (count != 0) {
                        expected = (op == VmOp::Shld64) ? ((dest << count) | (src >> (64 - count)))
                                                        : ((dest >> count) | (src << (64 - count)));
                    }
                    if (t.final_stack[0] != expected) {
                        ok = false;
                        break;
                    }
                }
                if (ok) {
                    matches.push_back(op);
                }
            }
            if (matches.size() == 1) {
                out = HandlerInfo{true, matches[0], VmCond::E, OperandKind::None};
                return true;
            }
            if (matches.size() > 1) {
                if (error != nullptr) {
                    *error = "неоднозначная классификация Shld/Shrd для " + hex64(handler_va);
                }
                return false;
            }
        }
    }

    if (error != nullptr) {
        *error = "не удалось классифицировать обработчик " + hex64(handler_va) + " (dVSP=" + std::to_string(d_vsp) + ")";
    }
    return false;
}

}  // namespace

bool classify_handler(const PeImage& pe, const VmProfile& profile, std::uint64_t handler_va, HandlerInfo& out,
                      std::string* error) {
    ProbeHarness harness(pe, profile);
    HandlerInfo info;
    std::string local_error;
    if (!classify_impl(harness, profile, handler_va, info, &local_error)) {
        if (error != nullptr) {
            *error = local_error;
        }
        return false;
    }
    out = info;
    return true;
}

bool classify_table(const PeImage& pe, const VmProfile& profile, ClassifiedTable& out, std::string* error) {
    ProbeHarness harness(pe, profile);
    ClassifiedTable result;
    for (int i = 0; i < 64; ++i) {
        HandlerInfo info;
        std::string local_error;
        if (!classify_impl(harness, profile, profile.handler_table[static_cast<std::size_t>(i)], info, &local_error)) {
            if (error != nullptr) {
                *error = "таблица[" + std::to_string(i) + "]: " + local_error;
            }
            return false;
        }
        result.handlers[static_cast<std::size_t>(i)] = info;
    }
    out = result;
    return true;
}

}  // namespace mcvmp
