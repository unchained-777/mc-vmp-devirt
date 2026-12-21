#include "vmp_internal.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <deque>
#include <map>
#include <sstream>

namespace mcvmp {
namespace {

std::string hex64(std::uint64_t value) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "0x%llX", static_cast<unsigned long long>(value));
    return buffer;
}

int table_index_for(const VmProfile& profile, std::uint64_t handler_va) {
    for (int i = 0; i < 64; ++i) {
        if (profile.handler_table[static_cast<std::size_t>(i)] == handler_va) {
            return i;
        }
    }
    return -1;
}

bool run_handler(Emulator& emu, std::string* error) {
    const EmuStop stop = emu.run(3000);
    if (stop.reason != EmuStop::Reason::IndirectJmp) {
        if (error != nullptr) {
            *error = "обработчик завершился не переходом в диспетчер: " + stop.message +
                     " (шагов " + std::to_string(stop.steps) + ")";
        }
        return false;
    }
    return true;
}

std::uint64_t flip_condition_flags(std::uint64_t flags, VmCond cond) {
    const bool old_truth = eval_condition(static_cast<int>(cond), flags);
    for (int delta = 1; delta < 32; ++delta) {
        std::uint64_t candidate = flags;
        if (delta & 1) candidate ^= kFlagCF;
        if (delta & 2) candidate ^= kFlagPF;
        if (delta & 4) candidate ^= kFlagZF;
        if (delta & 8) candidate ^= kFlagSF;
        if (delta & 16) candidate ^= kFlagOF;
        if (eval_condition(static_cast<int>(cond), candidate) != old_truth) {
            return candidate;
        }
    }
    return flags;
}

void decode_instruction_operands(Emulator& emu, const VmProfile& profile, const HandlerInfo& info,
                                 std::uint64_t vip, LiftedInstruction& rec) {
    const std::uint64_t key = emu.regs.gpr[profile.reg_key];
    switch (info.operand) {
        case OperandKind::Slot4XorKey:
        case OperandKind::Slot4Plain: {
            const std::uint8_t raw = static_cast<std::uint8_t>(emu.mem.peek(vip + 1, 1));
            rec.slot = internal::decode_slot_operand(info.operand, raw, key);
            break;
        }
        case OperandKind::Imm64XorKey:
        case OperandKind::Imm64Plain:
        case OperandKind::Imm32XorKey:
        case OperandKind::Imm32Plain: {
            const int bytes = (info.operand == OperandKind::Imm32XorKey || info.operand == OperandKind::Imm32Plain) ? 4 : 8;
            std::uint8_t raw[8] = {};
            for (int i = 0; i < bytes; ++i) {
                raw[i] = static_cast<std::uint8_t>(emu.mem.peek(vip + 1 + static_cast<std::uint64_t>(i), 1));
            }
            rec.imm = internal::decode_imm_operand(info.operand, raw, key);
            break;
        }
        case OperandKind::None:
            break;
    }
}

struct Pending {
    std::uint64_t start_vip = 0;
    Emulator emu;
};

}  // namespace

bool lift_entry(const PeImage& pe, const VmEntryPoint& entry, const VmProfile& profile, const ClassifiedTable& table,
                LiftedEntry& out, std::string* error, int max_instructions) {
    Emulator start_emu;
    if (!internal::emulate_vm_entry(pe, entry, start_emu, error)) {
        return false;
    }

    LiftedEntry lifted;
    lifted.bytecode_va = profile.bytecode_va;

    std::deque<Pending> pending;
    Pending first;
    first.start_vip = profile.bytecode_va;
    first.emu = std::move(start_emu);
    pending.push_back(std::move(first));

    std::map<std::uint64_t, std::uint64_t> visited_keys;

    while (!pending.empty()) {
        Pending current = std::move(pending.front());
        pending.pop_front();

        const std::uint64_t start_vip = current.emu.regs.gpr[profile.reg_vip];
        const std::uint64_t start_key = current.emu.regs.gpr[profile.reg_key];
        auto visited = visited_keys.find(start_vip);
        if (visited != visited_keys.end()) {
            if (visited->second != start_key) {
                // Слияние путей с разными ключами допустимо, если первая же
                // инструкция вершины — vSetKey64: она нормализует KEY, и дальше
                // оба пути дают одинаковый листинг.
                const int idx = table_index_for(profile, current.emu.regs.rip);
                const bool normalizes =
                    idx >= 0 && table.handlers[static_cast<std::size_t>(idx)].valid &&
                    table.handlers[static_cast<std::size_t>(idx)].op == VmOp::SetKey64;
                if (!normalizes) {
                    if (error != nullptr) {
                        *error = "конфликт ключа в вершине " + hex64(start_vip) + ": разные пути дают разные ключи";
                    }
                    return false;
                }
            }
            continue;
        }
        visited_keys[start_vip] = start_key;

        Emulator emu = std::move(current.emu);
        LiftedBlock block;
        block.start_vip = start_vip;

        for (;;) {
            if (lifted.instruction_count + static_cast<int>(block.instructions.size()) >= max_instructions) {
                if (error != nullptr) {
                    *error = "превышен лимит инструкций при лифтинге (" + std::to_string(max_instructions) + ")";
                }
                return false;
            }
            const std::uint64_t handler_va = emu.regs.rip;
            const int index = table_index_for(profile, handler_va);
            if (index < 0) {
                if (error != nullptr) {
                    *error = "обработчик " + hex64(handler_va) + " отсутствует в таблице";
                }
                return false;
            }
            const HandlerInfo& info = table.handlers[static_cast<std::size_t>(index)];
            if (!info.valid) {
                if (error != nullptr) {
                    *error = "обработчик " + hex64(handler_va) + " не классифицирован";
                }
                return false;
            }
            const std::uint64_t vip = emu.regs.gpr[profile.reg_vip];
            LiftedInstruction rec;
            rec.vip = vip;
            rec.op = info.op;
            rec.cond = info.cond;
            rec.handler_va = handler_va;
            decode_instruction_operands(emu, profile, info, vip, rec);

            if (info.operand == OperandKind::Slot4XorKey || info.operand == OperandKind::Slot4Plain) {
                if (rec.slot < 0 || rec.slot >= 16) {
                    if (error != nullptr) {
                        *error = "декодирован некорректный слот " + std::to_string(rec.slot) + " по адресу " + hex64(vip);
                    }
                    return false;
                }
            }

            switch (info.op) {
                case VmOp::VmExit: {
                    block.instructions.push_back(rec);
                    break;
                }
                case VmOp::Jmp: {
                    rec.target = emu.mem.peek(emu.regs.gpr[profile.reg_vsp], 8);
                    block.instructions.push_back(rec);
                    std::string step_error;
                    if (!run_handler(emu, &step_error)) {
                        if (error != nullptr) {
                            *error = step_error;
                        }
                        return false;
                    }
                    const std::uint64_t next_vip = emu.regs.gpr[profile.reg_vip];
                    if (next_vip != rec.target) {
                        if (error != nullptr) {
                            *error = "vJmp: VIP после обработчика " + hex64(next_vip) + " не совпал с целью " + hex64(rec.target);
                        }
                        return false;
                    }
                    Pending next;
                    next.start_vip = next_vip;
                    next.emu = std::move(emu);
                    pending.push_back(std::move(next));
                    break;
                }
                case VmOp::Jcc: {
                    rec.target = emu.mem.peek(emu.regs.gpr[profile.reg_vsp], 8);
                    rec.fallthrough = vip + 1;
                    block.instructions.push_back(rec);

                    Emulator taken_like = emu;
                    std::string step_error;
                    if (!run_handler(taken_like, &step_error)) {
                        if (error != nullptr) {
                            *error = step_error;
                        }
                        return false;
                    }
                    const std::uint64_t vip_a = taken_like.regs.gpr[profile.reg_vip];
                    if (vip_a != rec.target && vip_a != rec.fallthrough) {
                        if (error != nullptr) {
                            *error = "vJcc: VIP после обработчика " + hex64(vip_a) + " не равен ни цели, ни fallthrough";
                        }
                        return false;
                    }

                    Emulator flipped = emu;
                    const std::uint64_t ctx_addr = flipped.regs.gpr[profile.reg_ctx] +
                                                   static_cast<std::uint64_t>(profile.flags_slot) * 8;
                    const std::uint64_t old_flags = flipped.mem.peek(ctx_addr, 8);
                    const std::uint64_t new_flags = flip_condition_flags(old_flags, info.cond);
                    if (new_flags == old_flags) {
                        if (error != nullptr) {
                            *error = "vJcc: не удалось инвертировать условие " + std::string(vm_cond_name(info.cond));
                        }
                        return false;
                    }
                    flipped.mem.write(ctx_addr, 8, new_flags);
                    if (!run_handler(flipped, &step_error)) {
                        if (error != nullptr) {
                            *error = step_error;
                        }
                        return false;
                    }
                    const std::uint64_t vip_b = flipped.regs.gpr[profile.reg_vip];

                    Emulator taken_state;
                    Emulator fall_state;
                    if (vip_a == rec.target) {
                        if (vip_b != rec.fallthrough) {
                            if (error != nullptr) {
                                *error = "vJcc: второй путь не совпал с fallthrough";
                            }
                            return false;
                        }
                        taken_state = std::move(taken_like);
                        fall_state = std::move(flipped);
                    } else {
                        if (vip_b != rec.target) {
                            if (error != nullptr) {
                                *error = "vJcc: второй путь не совпал с целью";
                            }
                            return false;
                        }
                        fall_state = std::move(taken_like);
                        taken_state = std::move(flipped);
                    }
                    Pending fall_pending;
                    fall_pending.start_vip = rec.fallthrough;
                    fall_pending.emu = std::move(fall_state);
                    pending.push_back(std::move(fall_pending));
                    Pending taken_pending;
                    taken_pending.start_vip = rec.target;
                    taken_pending.emu = std::move(taken_state);
                    pending.push_back(std::move(taken_pending));
                    break;
                }
                default: {
                    block.instructions.push_back(rec);
                    std::string step_error;
                    if (!run_handler(emu, &step_error)) {
                        if (error != nullptr) {
                            *error = step_error;
                        }
                        return false;
                    }
                    continue;
                }
            }
            break;  // терминатор блока
        }

        lifted.instruction_count += static_cast<int>(block.instructions.size());
        lifted.blocks.push_back(std::move(block));
    }

    out = std::move(lifted);
    return true;
}

namespace {

std::string slot_display(const VmProfile& profile, int slot) {
    if (slot == profile.flags_slot) {
        return "vFLAGS";
    }
    if (slot >= 0 && slot < 16) {
        const int reg = profile.slot_to_reg[static_cast<std::size_t>(slot)];
        if (reg >= 0 && reg < 16) {
            std::string name = kRegisterNames[reg];
            for (char& c : name) {
                c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
            }
            return "v" + name;
        }
    }
    return "ctx[" + std::to_string(slot) + "]";
}

}  // namespace

void print_lifted_entry(const LiftedEntry& lifted, const VmProfile& profile, std::ostream& os) {
    os << "роли: VIP=" << kRegisterNames[profile.reg_vip] << " VSP=" << kRegisterNames[profile.reg_vsp]
       << " KEY=" << kRegisterNames[profile.reg_key] << " TABLE=" << kRegisterNames[profile.reg_table]
       << " CTX=" << kRegisterNames[profile.reg_ctx] << ", слот флагов=" << profile.flags_slot << "\n";
    int block_index = 0;
    for (const LiftedBlock& block : lifted.blocks) {
        os << "блок " << block_index++ << " (VIP 0x" << std::hex << std::uppercase << block.start_vip << std::dec << "):\n";
        for (const LiftedInstruction& insn : block.instructions) {
            char prefix[64];
            std::snprintf(prefix, sizeof(prefix), "  0x%llX: ", static_cast<unsigned long long>(insn.vip));
            os << prefix << vm_op_name(insn.op);
            switch (insn.op) {
                case VmOp::PushReg64:
                case VmOp::PushReg32:
                case VmOp::PopReg64:
                case VmOp::PopReg32:
                    os << " " << slot_display(profile, insn.slot);
                    break;
                case VmOp::PushImm64:
                    os << " 0x" << std::hex << std::uppercase << insn.imm << std::dec;
                    break;
                case VmOp::PushImm32:
                    os << " 0x" << std::hex << std::uppercase << (insn.imm & 0xFFFFFFFFull) << std::dec;
                    break;
                case VmOp::SetKey64:
                    os << " 0x" << std::hex << std::uppercase << insn.imm << std::dec;
                    break;
                case VmOp::Jcc:
                    os << " " << vm_cond_name(insn.cond) << " -> 0x" << std::hex << std::uppercase << insn.target
                       << " (fallthrough 0x" << insn.fallthrough << ")" << std::dec;
                    break;
                case VmOp::Jmp:
                    os << " -> 0x" << std::hex << std::uppercase << insn.target << std::dec;
                    break;
                default:
                    break;
            }
            os << "\n";
        }
    }
}

}  // namespace mcvmp
