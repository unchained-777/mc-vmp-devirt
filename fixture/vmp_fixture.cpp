#include "vmp_fixture.h"

#include <algorithm>
#include <cassert>
#include <cstring>
#include <stdexcept>

#include "mcvmp/x64_emu.h"

namespace mcvmp {
namespace {

constexpr std::uint64_t kImageBase = 0x140000000ull;
constexpr std::uint32_t kTextRva = 0x1000;
constexpr std::uint32_t kTextSize = 0x4000;
constexpr std::uint32_t kTextRaw = 0x400;
constexpr std::uint32_t kDataRva = 0x5000;
constexpr std::uint32_t kDataSize = 0x4000;
constexpr std::uint32_t kDataRaw = kTextRaw + kTextSize;

constexpr std::uint32_t kStub0Rva = 0x1000;
constexpr std::uint32_t kStub1Rva = 0x1020;
constexpr std::uint32_t kVmEntryRva = 0x1040;

constexpr std::uint32_t kBytecode0Rva = kDataRva + 0x000;
constexpr std::uint32_t kBytecode1Rva = kDataRva + 0x400;
constexpr std::uint32_t kScratchOffset = 0x800;
constexpr std::uint32_t kTableOffset = 0x1000;
constexpr std::uint32_t kTableRva = kDataRva + kTableOffset;

constexpr int kTableEntries = 64;

struct Rng {
    std::uint64_t state;
    explicit Rng(std::uint64_t seed) : state(seed ? seed : 0x9E3779B97F4A7C15ull) {}
    std::uint64_t next() {
        std::uint64_t z = (state += 0x9E3779B97F4A7C15ull);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        return z ^ (z >> 31);
    }
    std::uint64_t below(std::uint64_t n) { return next() % n; }
    template <typename T>
    const T& pick(const std::vector<T>& items) {
        return items[static_cast<std::size_t>(below(items.size()))];
    }
};

std::uint64_t rotl64(std::uint64_t value, int rot) {
    rot &= 63;
    if (rot == 0) {
        return value;
    }
    return (value << rot) | (value >> (64 - rot));
}

// ---------------------------------------------------------------------------
// Минимальный эмиттер машинного кода x64 (только нужные формы инструкций)
// ---------------------------------------------------------------------------

struct Asm {
    std::uint64_t base_va;
    std::vector<std::uint8_t> out;

    explicit Asm(std::uint64_t va = 0) : base_va(va) {}

    std::uint64_t cur_va() const { return base_va + out.size(); }

    void u8(std::uint8_t v) { out.push_back(v); }
    void u16(std::uint16_t v) {
        u8(static_cast<std::uint8_t>(v));
        u8(static_cast<std::uint8_t>(v >> 8));
    }
    void u32(std::uint32_t v) {
        for (int i = 0; i < 4; ++i) {
            u8(static_cast<std::uint8_t>(v >> (8 * i)));
        }
    }
    void u64(std::uint64_t v) {
        for (int i = 0; i < 8; ++i) {
            u8(static_cast<std::uint8_t>(v >> (8 * i)));
        }
    }

    void rex(bool w, bool r, bool x, bool b) {
        std::uint8_t rex_byte = 0x40;
        if (w) rex_byte |= 8;
        if (r) rex_byte |= 4;
        if (x) rex_byte |= 2;
        if (b) rex_byte |= 1;
        if (rex_byte != 0x40) {
            u8(rex_byte);
        }
    }

    void modrm3(int reg, int rm) { u8(static_cast<std::uint8_t>(0xC0 | ((reg & 7) << 3) | (rm & 7))); }

    // Дописывает ModRM+SIB+disp для памяти [base + index*2^scale_log2 + disp].
    // base/index: -1 = отсутствует. Выставляет биты REX.R/X/B.
    static void append_mem(std::vector<std::uint8_t>& tail, int reg_field, int base, int index, int scale_log2,
                           std::int32_t disp, bool& r_out, bool& x_out, bool& b_out) {
        r_out = (reg_field & 8) != 0;
        x_out = (index >= 0 && (index & 8) != 0);
        b_out = (base >= 0 && (base & 8) != 0);
        const int reg_low = reg_field & 7;
        auto emit_disp = [&](int mod) {
            if (mod == 1) {
                tail.push_back(static_cast<std::uint8_t>(static_cast<std::int8_t>(disp)));
            } else if (mod == 2) {
                const std::uint32_t d = static_cast<std::uint32_t>(disp);
                for (int i = 0; i < 4; ++i) {
                    tail.push_back(static_cast<std::uint8_t>(d >> (8 * i)));
                }
            }
        };
        const bool need_sib = (index >= 0) || (base >= 0 && (base & 7) == 4) || (base < 0);
        if (!need_sib) {
            int mod = 0;
            if (disp == 0 && (base & 7) != 5) {
                mod = 0;
            } else if (disp >= -128 && disp <= 127) {
                mod = 1;
            } else {
                mod = 2;
            }
            tail.push_back(static_cast<std::uint8_t>((mod << 6) | (reg_low << 3) | (base & 7)));
            emit_disp(mod);
            return;
        }
        const int base_low = (base >= 0) ? (base & 7) : 5;
        const int index_low = (index >= 0) ? (index & 7) : 4;
        int mod = 0;
        if (base < 0) {
            mod = 0;
        } else if (disp == 0 && (base & 7) != 5) {
            mod = 0;
        } else if (disp >= -128 && disp <= 127) {
            mod = 1;
        } else {
            mod = 2;
        }
        tail.push_back(static_cast<std::uint8_t>((mod << 6) | (reg_low << 3) | 4));
        tail.push_back(static_cast<std::uint8_t>((scale_log2 << 6) | (index_low << 3) | base_low));
        if (base < 0) {
            const std::uint32_t d = static_cast<std::uint32_t>(disp);
            for (int i = 0; i < 4; ++i) {
                tail.push_back(static_cast<std::uint8_t>(d >> (8 * i)));
            }
        } else {
            emit_disp(mod);
        }
    }

    void op_mem(bool w, std::uint8_t opcode, int reg_field, int base, int index, int scale_log2, std::int32_t disp) {
        std::vector<std::uint8_t> tail;
        bool r = false, x = false, b = false;
        append_mem(tail, reg_field, base, index, scale_log2, disp, r, x, b);
        rex(w, r, x, b);
        u8(opcode);
        out.insert(out.end(), tail.begin(), tail.end());
    }

    void op_mem_0f(bool w, std::uint8_t opcode2, int reg_field, int base, int index, int scale_log2,
                   std::int32_t disp) {
        std::vector<std::uint8_t> tail;
        bool r = false, x = false, b = false;
        append_mem(tail, reg_field, base, index, scale_log2, disp, r, x, b);
        rex(w, r, x, b);
        u8(0x0F);
        u8(opcode2);
        out.insert(out.end(), tail.begin(), tail.end());
    }

    void mov_rr(int dst, int src, int size) {
        rex(size == 8, src >= 8, false, dst >= 8);
        u8(0x89);
        modrm3(src, dst);
    }

    void mov_ri(int dst, std::uint64_t imm, int size) {
        rex(size == 8, false, false, dst >= 8);
        u8(static_cast<std::uint8_t>(0xB8 + (dst & 7)));
        if (size == 8) {
            u64(imm);
        } else if (size == 4) {
            u32(static_cast<std::uint32_t>(imm));
        } else {
            u16(static_cast<std::uint16_t>(imm));
        }
    }

    void mov_rm(int dst, int base, int index, int scale_log2, std::int32_t disp, int size) {
        op_mem(size == 8, 0x8B, dst, base, index, scale_log2, disp);
    }

    void mov_mr(int base, int index, int scale_log2, std::int32_t disp, int src, int size) {
        op_mem(size == 8, 0x89, src, base, index, scale_log2, disp);
    }

    void movzx_r32_m8(int dst, int base, int index, int scale_log2, std::int32_t disp) {
        op_mem_0f(false, 0xB6, dst, base, index, scale_log2, disp);
    }

    void lea(int dst, int base, int index, int scale_log2, std::int32_t disp) {
        op_mem(true, 0x8D, dst, base, index, scale_log2, disp);
    }

    void lea_rip(int dst, std::int32_t disp) {
        rex(true, dst >= 8, false, false);
        u8(0x8D);
        u8(static_cast<std::uint8_t>(((dst & 7) << 3) | 5));
        u32(static_cast<std::uint32_t>(disp));
    }

    // alu: 0 add, 1 or, 4 and, 5 sub, 6 xor
    void alu_rr(int alu, int dst, int src, int size) {
        static const std::uint8_t kBase[8] = {0x00, 0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38};
        rex(size == 8, src >= 8, false, dst >= 8);
        u8(static_cast<std::uint8_t>(kBase[alu & 7] + (size == 1 ? 0 : 1)));
        modrm3(src, dst);
    }

    void alu_ri(int alu, int dst, std::int32_t imm, int size) {
        rex(size == 8, false, false, dst >= 8);
        if (imm >= -128 && imm <= 127) {
            u8(0x83);
            modrm3(alu, dst);
            u8(static_cast<std::uint8_t>(static_cast<std::int8_t>(imm)));
        } else {
            u8(0x81);
            modrm3(alu, dst);
            u32(static_cast<std::uint32_t>(imm));
        }
    }

    void not_r(int reg, int size) {
        rex(size == 8, false, false, reg >= 8);
        u8(0xF7);
        modrm3(2, reg);
    }

    void imul_rr(int dst, int src, int size) {
        rex(size == 8, dst >= 8, false, src >= 8);
        u8(0x0F);
        u8(0xAF);
        modrm3(dst, src);
    }

    void shift_cl(int op, int dst, int size) {
        rex(size == 8, false, false, dst >= 8);
        u8(0xD3);
        modrm3(op, dst);
    }

    void rol_ri(int dst, int imm, int size) {
        rex(size == 8, false, false, dst >= 8);
        u8(0xC1);
        modrm3(0, dst);
        u8(static_cast<std::uint8_t>(imm));
    }

    void div_r(int reg, int size, bool is_signed) {
        rex(size == 8, false, false, reg >= 8);
        u8(0xF7);
        modrm3(is_signed ? 7 : 6, reg);
    }

    void cqo() {
        u8(0x48);
        u8(0x99);
    }

    void shld_cl(int dst, int src, int size) {
        rex(size == 8, src >= 8, false, dst >= 8);
        u8(0x0F);
        u8(0xA5);
        modrm3(src, dst);
    }

    void shrd_cl(int dst, int src, int size) {
        rex(size == 8, src >= 8, false, dst >= 8);
        u8(0x0F);
        u8(0xAD);
        modrm3(src, dst);
    }

    void jmp_reg(int reg) {
        if (reg >= 8) {
            u8(0x41);
        }
        u8(0xFF);
        modrm3(4, reg);
    }

    void xchg_rr(int a, int b, int size) {
        rex(size == 8, a >= 8, false, b >= 8);
        u8(0x87);
        modrm3(a, b);
    }

    void push_r(int reg) {
        if (reg >= 8) {
            u8(0x41);
        }
        u8(static_cast<std::uint8_t>(0x50 + (reg & 7)));
    }

    void pop_r(int reg) {
        if (reg >= 8) {
            u8(0x41);
        }
        u8(static_cast<std::uint8_t>(0x58 + (reg & 7)));
    }

    void pushfq() { u8(0x9C); }
    void popfq() { u8(0x9D); }
    void ret_imm16(std::uint16_t imm) {
        u8(0xC2);
        u16(imm);
    }

    void push_imm32(std::uint32_t imm) {
        u8(0x68);
        u32(imm);
    }

    void nop() { u8(0x90); }

    void jmp_abs(std::uint64_t target_va) {
        u8(0xE9);
        const std::int64_t rel = static_cast<std::int64_t>(target_va) - static_cast<std::int64_t>(cur_va() + 4);
        u32(static_cast<std::uint32_t>(static_cast<std::int32_t>(rel)));
    }

    void call_abs(std::uint64_t target_va) {
        u8(0xE8);
        const std::int64_t rel = static_cast<std::int64_t>(target_va) - static_cast<std::int64_t>(cur_va() + 4);
        u32(static_cast<std::uint32_t>(static_cast<std::int32_t>(rel)));
    }

    std::size_t jmp_rel32_placeholder() {
        u8(0xE9);
        const std::size_t disp_pos = out.size();
        u32(0);
        return disp_pos;
    }

    void patch_rel32(std::size_t disp_pos, std::uint64_t target_va) {
        const std::int64_t rel = static_cast<std::int64_t>(target_va) - static_cast<std::int64_t>(base_va + disp_pos + 4);
        const std::uint32_t r = static_cast<std::uint32_t>(static_cast<std::int32_t>(rel));
        for (int i = 0; i < 4; ++i) {
            out[disp_pos + static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(r >> (8 * i));
        }
    }

    std::size_t jcc8_placeholder(int cc) {
        u8(static_cast<std::uint8_t>(0x70 + (cc & 15)));
        const std::size_t disp_pos = out.size();
        u8(0);
        return disp_pos;
    }

    std::size_t jmp8_placeholder() {
        u8(0xEB);
        const std::size_t disp_pos = out.size();
        u8(0);
        return disp_pos;
    }

    void patch_rel8(std::size_t disp_pos, std::size_t target_pos) {
        const int rel = static_cast<int>(target_pos) - static_cast<int>(disp_pos + 1);
        out[disp_pos] = static_cast<std::uint8_t>(static_cast<std::int8_t>(rel));
    }

    void jmp_mem_sib(int base, int index, int scale_log2, std::int32_t disp) {
        op_mem(false, 0xFF, 4, base, index, scale_log2, disp);
    }
};

// ---------------------------------------------------------------------------
// Семантики и байткод
// ---------------------------------------------------------------------------

struct SemSpec {
    VmOp op;
    VmCond cond;
};

struct RoleSet {
    int vip;
    int vsp;
    int key;
    int table;
    int ctx;
};

struct FixtureInsn {
    VmOp op;
    int slot = -1;
    std::uint64_t imm = 0;
    VmCond cond = VmCond::E;
};

struct BytecodeEncoder {
    std::vector<SemSpec> table;
    Rng* rng;
    int key_rotation;
    std::uint64_t bytecode_va;
    std::vector<std::uint8_t> buf;
    std::vector<FixtureTruthOp> truth_ops;
    std::uint64_t first_handler_key = 0;

    int index_for(VmOp op, VmCond cond) {
        std::vector<int> matches;
        for (int i = 0; i < static_cast<int>(table.size()); ++i) {
            if (table[static_cast<std::size_t>(i)].op == op && (op != VmOp::Jcc || table[static_cast<std::size_t>(i)].cond == cond)) {
                matches.push_back(i);
            }
        }
        return matches[static_cast<std::size_t>(rng->below(matches.size()))];
    }

    void append(const FixtureInsn& insn, std::uint64_t& key_prev) {
        const int table_index = index_for(insn.op, insn.cond);
        const std::uint64_t enc_low = (static_cast<std::uint64_t>(table_index) ^ key_prev) & 0x3Full;
        const std::uint8_t enc = static_cast<std::uint8_t>(enc_low | (rng->next() & 0xC0ull));
        const std::uint64_t key_handler = rotl64(key_prev, key_rotation) ^ static_cast<std::uint64_t>(enc);
        if (truth_ops.empty()) {
            first_handler_key = key_handler;
        }
        FixtureTruthOp truth;
        truth.vip = bytecode_va + buf.size();
        truth.op = insn.op;
        truth.slot = insn.slot;
        truth.imm = insn.imm;
        truth.cond = insn.cond;
        truth_ops.push_back(truth);
        buf.push_back(enc);
        switch (operand_kind_for(insn.op)) {
            case OperandKind::Slot4XorKey: {
                const std::uint8_t raw = static_cast<std::uint8_t>(((insn.slot ^ key_handler) & 0x0Full) | (rng->next() & 0xF0ull));
                buf.push_back(raw);
                break;
            }
            case OperandKind::Slot4Plain: {
                buf.push_back(static_cast<std::uint8_t>((insn.slot & 0x0F) | (rng->next() & 0xF0ull)));
                break;
            }
            case OperandKind::Imm64XorKey: {
                const std::uint64_t raw = insn.imm ^ key_handler;
                for (int i = 0; i < 8; ++i) {
                    buf.push_back(static_cast<std::uint8_t>(raw >> (8 * i)));
                }
                break;
            }
            case OperandKind::Imm64Plain: {
                for (int i = 0; i < 8; ++i) {
                    buf.push_back(static_cast<std::uint8_t>(insn.imm >> (8 * i)));
                }
                break;
            }
            case OperandKind::Imm32XorKey: {
                const std::uint32_t raw = static_cast<std::uint32_t>(insn.imm) ^ static_cast<std::uint32_t>(key_handler & 0xFFFFFFFFull);
                for (int i = 0; i < 4; ++i) {
                    buf.push_back(static_cast<std::uint8_t>(raw >> (8 * i)));
                }
                break;
            }
            case OperandKind::Imm32Plain: {
                for (int i = 0; i < 4; ++i) {
                    buf.push_back(static_cast<std::uint8_t>(static_cast<std::uint32_t>(insn.imm) >> (8 * i)));
                }
                break;
            }
            case OperandKind::None:
                break;
        }
        // vSetKey64 перезаписывает KEY операндом, поэтому следующая инструкция
        // шифруется уже относительно нового ключа (а не key_handler).
        key_prev = (insn.op == VmOp::SetKey64) ? insn.imm : key_handler;
    }
};

int block_size(const std::vector<FixtureInsn>& block) {
    int size = 0;
    for (const FixtureInsn& insn : block) {
        size += vm_insn_size(insn.op);
    }
    return size;
}

// ---------------------------------------------------------------------------
// Генерация обработчиков
// ---------------------------------------------------------------------------

struct EmitCtx {
    RoleSet roles;
    int flags_slot;
    int slot_to_reg[16];
    int key_rotation;
    std::uint64_t dispatcher_va;
    std::vector<int> scratch;
};

void emit_junk(Asm& a, const EmitCtx& ctx, Rng& rng) {
    const int count = static_cast<int>(rng.below(3));
    for (int i = 0; i < count; ++i) {
        switch (rng.below(4)) {
            case 0:
                a.nop();
                break;
            case 1: {
                const int reg = ctx.scratch[static_cast<std::size_t>(rng.below(ctx.scratch.size()))];
                a.mov_ri(reg, rng.next() & 0xFFFFFFFFull, 4);
                break;
            }
            case 2: {
                const int reg = ctx.scratch[static_cast<std::size_t>(rng.below(ctx.scratch.size()))];
                a.mov_ri(reg, rng.next(), 8);
                break;
            }
            default: {
                const int x = ctx.scratch[static_cast<std::size_t>(rng.below(ctx.scratch.size()))];
                const int y = ctx.scratch[static_cast<std::size_t>(rng.below(ctx.scratch.size()))];
                if (x != y) {
                    a.xchg_rr(x, y, 8);
                    a.xchg_rr(x, y, 8);
                } else {
                    a.nop();
                }
                break;
            }
        }
    }
}

void emit_handler(Asm& a, const SemSpec& spec, const EmitCtx& ctx, Rng& rng) {
    const int V = ctx.roles.vip;
    const int S = ctx.roles.vsp;
    const int K = ctx.roles.key;
    const int C = ctx.roles.ctx;
    const std::int32_t flags_off = static_cast<std::int32_t>(ctx.flags_slot * 8);

    std::vector<int> pool = ctx.scratch;
    if (spec.op == VmOp::Shl64 || spec.op == VmOp::Shr64 || spec.op == VmOp::Shl32 || spec.op == VmOp::Shr32 ||
        spec.op == VmOp::Shld64 || spec.op == VmOp::Shrd64) {
        // Сдвиг использует CL; временные регистры не должны пересекаться с RCX,
        // иначе mov ecx / pop rcx затрут сохраняемое значение.
        pool.erase(std::remove(pool.begin(), pool.end(), REG_RCX), pool.end());
    }
    if (spec.op == VmOp::Div64 || spec.op == VmOp::Idiv64) {
        // Деление использует RAX/RDX; они сохраняются на стеке, а временные
        // регистры не должны с ними пересекаться.
        pool.erase(std::remove(pool.begin(), pool.end(), REG_RAX), pool.end());
        pool.erase(std::remove(pool.begin(), pool.end(), REG_RDX), pool.end());
    }
    for (std::size_t i = pool.size(); i > 1; --i) {
        const std::size_t j = static_cast<std::size_t>(rng.below(i));
        std::swap(pool[i - 1], pool[j]);
    }
    const int t1 = pool[0];
    const int t2 = pool[1];
    const int t3 = pool[2];

    auto advance_vip = [&](int amount) { a.alu_ri(0, V, amount, 8); };
    auto push_value = [&](int reg) {
        a.alu_ri(5, S, 8, 8);
        a.mov_mr(S, -1, 0, 0, reg, 8);
    };
    auto pop_value = [&](int reg) {
        a.mov_rm(reg, S, -1, 0, 0, 8);
        a.alu_ri(0, S, 8, 8);
    };
    auto decode_slot = [&](int dst) {
        a.movzx_r32_m8(dst, V, -1, 0, 1);
        a.alu_rr(6, dst, K, 4);
        a.alu_ri(4, dst, 15, 4);
    };
    auto store_flags_and_push = [&](int result_reg) {
        a.pushfq();
        a.pop_r(t3);
        push_value(result_reg);
        a.mov_mr(C, -1, 0, flags_off, t3, 8);
    };

    emit_junk(a, ctx, rng);

    switch (spec.op) {
        case VmOp::PushReg64: {
            decode_slot(t1);
            a.mov_rm(t2, C, t1, 3, 0, 8);
            advance_vip(2);
            push_value(t2);
            break;
        }
        case VmOp::PushReg32: {
            decode_slot(t1);
            a.mov_rm(t2, C, t1, 3, 0, 4);
            advance_vip(2);
            push_value(t2);
            break;
        }
        case VmOp::PopReg64: {
            decode_slot(t1);
            pop_value(t2);
            a.mov_mr(C, t1, 3, 0, t2, 8);
            advance_vip(2);
            break;
        }
        case VmOp::PopReg32: {
            decode_slot(t1);
            a.mov_rm(t2, S, -1, 0, 0, 4);
            a.alu_ri(0, S, 8, 8);
            a.mov_mr(C, t1, 3, 0, t2, 8);
            advance_vip(2);
            break;
        }
        case VmOp::PushImm64: {
            a.mov_rm(t1, V, -1, 0, 1, 8);
            a.alu_rr(6, t1, K, 8);
            advance_vip(9);
            push_value(t1);
            break;
        }
        case VmOp::PushImm32: {
            a.mov_rm(t1, V, -1, 0, 1, 4);
            a.alu_rr(6, t1, K, 4);
            advance_vip(5);
            push_value(t1);
            break;
        }
        case VmOp::SetKey64: {
            a.mov_rm(t1, V, -1, 0, 1, 8);  // новый ключ (открытый imm64)
            a.mov_rr(K, t1, 8);
            advance_vip(9);
            break;
        }
        case VmOp::Add64:
        case VmOp::Add32:
        case VmOp::Nor64:
        case VmOp::Nor32:
        case VmOp::Nand64:
        case VmOp::Nand32:
        case VmOp::Mul64:
        case VmOp::Mul32: {
            pop_value(t1);
            pop_value(t2);
            switch (spec.op) {
                case VmOp::Add64:
                    a.alu_rr(0, t1, t2, 8);
                    break;
                case VmOp::Add32:
                    a.alu_rr(0, t1, t2, 4);
                    break;
                case VmOp::Nor64:
                    a.alu_rr(1, t1, t2, 8);
                    a.not_r(t1, 8);
                    break;
                case VmOp::Nor32:
                    a.alu_rr(1, t1, t2, 4);
                    a.not_r(t1, 4);
                    break;
                case VmOp::Nand64:
                    a.alu_rr(4, t1, t2, 8);
                    a.not_r(t1, 8);
                    break;
                case VmOp::Nand32:
                    a.alu_rr(4, t1, t2, 4);
                    a.not_r(t1, 4);
                    break;
                case VmOp::Mul32:
                    a.imul_rr(t1, t2, 4);
                    break;
                default:  // Mul64
                    a.imul_rr(t1, t2, 8);
                    break;
            }
            store_flags_and_push(t1);
            advance_vip(1);
            break;
        }
        case VmOp::Shl64:
        case VmOp::Shr64:
        case VmOp::Shl32:
        case VmOp::Shr32: {
            const bool is32 = (spec.op == VmOp::Shl32 || spec.op == VmOp::Shr32);
            pop_value(t1);
            pop_value(t2);
            a.push_r(REG_RCX);
            a.mov_rr(REG_RCX, t2, 4);
            a.shift_cl((spec.op == VmOp::Shl64 || spec.op == VmOp::Shl32) ? 4 : 5, t1, is32 ? 4 : 8);
            a.pushfq();
            a.pop_r(t3);
            a.pop_r(REG_RCX);
            push_value(t1);
            a.mov_mr(C, -1, 0, flags_off, t3, 8);
            advance_vip(1);
            break;
        }
        case VmOp::Shld64:
        case VmOp::Shrd64: {
            pop_value(t1);  // count (S0)
            pop_value(t2);  // src (S1)
            pop_value(t3);  // dest (S2)
            a.push_r(REG_RCX);
            a.mov_rr(REG_RCX, t1, 4);
            if (spec.op == VmOp::Shld64) {
                a.shld_cl(t3, t2, 8);
            } else {
                a.shrd_cl(t3, t2, 8);
            }
            a.pushfq();
            a.pop_r(t1);
            a.pop_r(REG_RCX);
            push_value(t3);
            a.mov_mr(C, -1, 0, flags_off, t1, 8);
            advance_vip(1);
            break;
        }
        case VmOp::Div64:
        case VmOp::Idiv64: {
            pop_value(t1);  // делимое (S0)
            pop_value(t2);  // делитель (S1)
            a.push_r(REG_RAX);
            a.push_r(REG_RDX);
            a.mov_rr(REG_RAX, t1, 8);
            if (spec.op == VmOp::Div64) {
                a.alu_rr(6, REG_RDX, REG_RDX, 4);  // xor edx, edx
            } else {
                a.cqo();
            }
            a.div_r(t2, 8, spec.op == VmOp::Idiv64);
            a.mov_rr(t3, REG_RAX, 8);  // частное
            a.mov_rr(t1, REG_RDX, 8);  // остаток
            a.pop_r(REG_RDX);
            a.pop_r(REG_RAX);
            push_value(t1);  // остаток (ниже)
            push_value(t3);  // частное (вершина)
            advance_vip(1);
            break;
        }
        case VmOp::ReadMem64: {
            pop_value(t1);
            a.mov_rm(t2, t1, -1, 0, 0, 8);
            push_value(t2);
            advance_vip(1);
            break;
        }
        case VmOp::WriteMem64: {
            pop_value(t1);
            pop_value(t2);
            a.mov_mr(t1, -1, 0, 0, t2, 8);
            advance_vip(1);
            break;
        }
        case VmOp::PushVSP: {
            a.mov_rr(t1, S, 8);
            push_value(t1);
            advance_vip(1);
            break;
        }
        case VmOp::PopVSP: {
            pop_value(t1);
            a.mov_rr(S, t1, 8);
            advance_vip(1);
            break;
        }
        case VmOp::PushFlags: {
            a.mov_rm(t1, C, -1, 0, flags_off, 8);
            push_value(t1);
            advance_vip(1);
            break;
        }
        case VmOp::PopFlags: {
            pop_value(t1);
            a.mov_mr(C, -1, 0, flags_off, t1, 8);
            advance_vip(1);
            break;
        }
        case VmOp::Jmp: {
            pop_value(t1);
            a.mov_rr(V, t1, 8);
            break;
        }
        case VmOp::VmExit: {
            a.mov_rr(REG_RSP, C, 8);
            for (int slot = 0; slot < 15; ++slot) {
                a.pop_r(ctx.slot_to_reg[slot]);
            }
            a.popfq();
            a.ret_imm16(8);
            return;  // без перехода в диспетчер
        }
        case VmOp::Jcc: {
            pop_value(t1);
            a.mov_rm(t2, C, -1, 0, flags_off, 8);
            a.push_r(t2);
            a.popfq();
            const std::size_t jcc_disp = a.jcc8_placeholder(static_cast<int>(spec.cond));
            advance_vip(1);
            const std::size_t jmp_disp = a.jmp8_placeholder();
            const std::size_t taken_pos = a.out.size();
            a.mov_rr(V, t1, 8);
            const std::size_t dispatch_pos = a.out.size();
            a.patch_rel8(jcc_disp, taken_pos);
            a.patch_rel8(jmp_disp, dispatch_pos);
            break;
        }
    }

    emit_junk(a, ctx, rng);
    a.jmp_abs(ctx.dispatcher_va);
}

Asm emit_dispatcher(std::uint64_t va, const RoleSet& roles, int key_rotation, int ds, int dt, int style) {
    Asm a(va);
    a.movzx_r32_m8(ds, roles.vip, -1, 0, 0);   // ds = *(uint8*)vip
    a.mov_rr(dt, ds, 4);                        // dt = ds
    a.alu_rr(6, dt, roles.key, 4);              // dt ^= key32
    a.alu_ri(4, dt, 63, 4);                     // dt &= 63
    a.rol_ri(roles.key, key_rotation, 8);       // key = rol64(key, rot)
    a.alu_rr(6, roles.key, ds, 8);              // key ^= ds
    if (style == 0) {
        a.jmp_mem_sib(roles.table, dt, 3, 0);   // jmp [table + dt*8]
    } else {
        a.mov_rm(ds, roles.table, dt, 3, 0, 8); // ds = [table + dt*8]
        a.jmp_reg(ds);                          // jmp ds
    }
    return a;
}

// ---------------------------------------------------------------------------
// Сборка PE
// ---------------------------------------------------------------------------

void put32(std::vector<std::uint8_t>& buf, std::size_t offset, std::uint32_t value) {
    for (int i = 0; i < 4; ++i) {
        buf[offset + static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(value >> (8 * i));
    }
}

void put64(std::vector<std::uint8_t>& buf, std::size_t offset, std::uint64_t value) {
    for (int i = 0; i < 8; ++i) {
        buf[offset + static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(value >> (8 * i));
    }
}

void put16(std::vector<std::uint8_t>& buf, std::size_t offset, std::uint16_t value) {
    buf[offset] = static_cast<std::uint8_t>(value);
    buf[offset + 1] = static_cast<std::uint8_t>(value >> 8);
}

std::vector<std::uint8_t> build_pe(const std::vector<std::uint8_t>& text, const std::vector<std::uint8_t>& data,
                                   std::uint32_t timestamp) {
    std::vector<std::uint8_t> file(0x400 + kTextSize + kDataSize, 0);
    file[0] = 'M';
    file[1] = 'Z';
    put32(file, 0x3C, 0x80);

    const std::size_t nt = 0x80;
    std::memcpy(file.data() + nt, "PE\0\0", 4);
    const std::size_t coff = nt + 4;
    put16(file, coff + 0, 0x8664);   // Machine AMD64
    put16(file, coff + 2, 2);        // NumberOfSections
    put32(file, coff + 4, timestamp);
    put16(file, coff + 16, 0xF0);    // SizeOfOptionalHeader
    put16(file, coff + 18, 0x0022);  // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    const std::size_t opt = coff + 20;
    put16(file, opt + 0, 0x20B);     // PE32+
    file[opt + 2] = 14;              // MajorLinkerVersion
    put32(file, opt + 4, kTextSize); // SizeOfCode
    put32(file, opt + 8, kDataSize); // SizeOfInitializedData
    put32(file, opt + 16, kStub0Rva);// AddressOfEntryPoint
    put32(file, opt + 20, kTextRva); // BaseOfCode
    put64(file, opt + 24, kImageBase);
    put32(file, opt + 32, 0x1000);   // SectionAlignment
    put32(file, opt + 36, 0x200);    // FileAlignment
    put16(file, opt + 40, 6);        // MajorOperatingSystemVersion
    put16(file, opt + 48, 6);        // MajorSubsystemVersion
    put32(file, opt + 56, 0x9000);   // SizeOfImage
    put32(file, opt + 60, 0x400);    // SizeOfHeaders
    put16(file, opt + 68, 3);        // Subsystem: Windows CUI
    put16(file, opt + 70, 0x8160);   // DllCharacteristics
    put64(file, opt + 72, 0x100000); // SizeOfStackReserve
    put64(file, opt + 80, 0x1000);   // SizeOfStackCommit
    put64(file, opt + 88, 0x100000); // SizeOfHeapReserve
    put64(file, opt + 96, 0x1000);   // SizeOfHeapCommit
    put32(file, opt + 108, 16);      // NumberOfRvaAndSizes

    const std::size_t sec = opt + 0xF0;
    auto write_section = [&](std::size_t off, const char* name, std::uint32_t vsize, std::uint32_t va,
                             std::uint32_t raw_size, std::uint32_t raw_ptr, std::uint32_t characteristics) {
        std::memset(file.data() + off, 0, 40);
        std::memcpy(file.data() + off, name, std::min<std::size_t>(8, std::strlen(name)));
        put32(file, off + 8, vsize);
        put32(file, off + 12, va);
        put32(file, off + 16, raw_size);
        put32(file, off + 20, raw_ptr);
        put32(file, off + 36, characteristics);
    };
    write_section(sec, ".text", kTextSize, kTextRva, kTextSize, kTextRaw, 0x60000020);
    write_section(sec + 40, ".vmpdata", kDataSize, kDataRva, kDataSize, kDataRaw, 0x40000040);

    std::memcpy(file.data() + kTextRaw, text.data(), kTextSize);
    std::memcpy(file.data() + kDataRaw, data.data(), kDataSize);
    return file;
}

std::vector<SemSpec> build_semantic_pool() {
    static const VmOp kBaseOps[] = {
        VmOp::PushImm64, VmOp::PushImm32, VmOp::PushReg64, VmOp::PushReg32, VmOp::PopReg64, VmOp::PopReg32,
        VmOp::Add64,     VmOp::Add32,     VmOp::Nor64,     VmOp::Nor32,     VmOp::Nand64,  VmOp::Nand32,
        VmOp::Shl64,     VmOp::Shr64,     VmOp::Shl32,     VmOp::Shr32,     VmOp::Mul64,   VmOp::Mul32,
        VmOp::Div64,     VmOp::Idiv64,    VmOp::Shld64,    VmOp::Shrd64,    VmOp::SetKey64, VmOp::ReadMem64,
        VmOp::WriteMem64, VmOp::PushVSP,  VmOp::PopVSP,    VmOp::PushFlags, VmOp::PopFlags, VmOp::Jmp,
        VmOp::VmExit};
    std::vector<SemSpec> pool;
    for (VmOp op : kBaseOps) {
        pool.push_back(SemSpec{op, VmCond::E});
    }
    for (int cc = 0; cc < 16; ++cc) {
        pool.push_back(SemSpec{VmOp::Jcc, static_cast<VmCond>(cc)});
    }
    return pool;
}

}  // namespace


namespace {

std::uint64_t align_up(std::uint64_t value, std::uint64_t alignment) {
    return (value + alignment - 1) / alignment * alignment;
}

std::size_t emit_vm_entry(Asm& a, const RoleSet& roles, const int slot_to_reg[16], std::uint64_t image_base,
                          std::uint64_t table_va, std::uint64_t initial_key, int temp_reg) {
    a.pushfq();
    for (int slot = 14; slot >= 0; --slot) {
        a.push_r(slot_to_reg[slot]);
    }
    a.mov_rr(roles.ctx, REG_RSP, 8);                     // ctx = rsp (сохранённые регистры + флаги)
    a.mov_rm(roles.vip, roles.ctx, -1, 0, 136, 4);       // vip = dword [ctx + 136] (RVA байткода)
    {
        const std::uint64_t next_va = a.cur_va() + 7;
        const std::int32_t disp = static_cast<std::int32_t>(static_cast<std::int64_t>(image_base) - static_cast<std::int64_t>(next_va));
        a.lea_rip(temp_reg, disp);                       // temp = ImageBase
    }
    a.alu_rr(0, roles.vip, temp_reg, 8);                 // vip += ImageBase
    a.lea(roles.vsp, roles.ctx, -1, 0, -0x400);          // vsp = ctx - 0x400
    {
        const std::uint64_t next_va = a.cur_va() + 7;
        const std::int32_t disp = static_cast<std::int32_t>(static_cast<std::int64_t>(table_va) - static_cast<std::int64_t>(next_va));
        a.lea_rip(roles.table, disp);                    // table = &handler_table
    }
    a.mov_ri(roles.key, initial_key, 8);
    return a.jmp_rel32_placeholder();                    // переход в общий диспетчер (патчится после раскладки)
}

}  // namespace

FixtureImage generate_fixture(std::uint64_t seed) {
    Rng rng(seed);
    FixtureImage image;
    image.image_base = kImageBase;
    image.text_rva = kTextRva;
    image.data_rva = kDataRva;
    image.table_va = kImageBase + kTableRva;
    image.table_rva = kTableRva;
    image.flags_slot = 15;
    image.scratch_va = kImageBase + kDataRva + kScratchOffset;

    // --- Роли регистров (случайная перестановка 15 GPR, кроме RSP) ---
    std::vector<int> registers = {REG_RAX, REG_RCX, REG_RDX, REG_RBX, REG_RBP, REG_RSI, REG_RDI,
                                  REG_R8,  REG_R9,  REG_R10, REG_R11, REG_R12, REG_R13, REG_R14, REG_R15};
    for (std::size_t i = registers.size(); i > 1; --i) {
        std::swap(registers[i - 1], registers[static_cast<std::size_t>(rng.below(i))]);
    }
    RoleSet roles{};
    roles.vip = registers[0];
    roles.vsp = registers[1];
    roles.key = registers[2];
    roles.table = registers[3];
    roles.ctx = registers[4];
    image.role_reg[static_cast<int>(VmRole::Vip)] = roles.vip;
    image.role_reg[static_cast<int>(VmRole::Vsp)] = roles.vsp;
    image.role_reg[static_cast<int>(VmRole::Key)] = roles.key;
    image.role_reg[static_cast<int>(VmRole::Table)] = roles.table;
    image.role_reg[static_cast<int>(VmRole::Ctx)] = roles.ctx;

    // Слоты контекста: случайная перестановка 15 регистров; слот 15 — виртуальные флаги.
    std::vector<int> slot_regs = registers;
    for (std::size_t i = slot_regs.size(); i > 1; --i) {
        std::swap(slot_regs[i - 1], slot_regs[static_cast<std::size_t>(rng.below(i))]);
    }
    for (int i = 0; i < 15; ++i) {
        image.slot_to_reg[i] = slot_regs[static_cast<std::size_t>(i)];
    }
    image.slot_to_reg[15] = -1;
    auto slot_of = [&](int reg) {
        for (int i = 0; i < 15; ++i) {
            if (image.slot_to_reg[i] == reg) {
                return i;
            }
        }
        return -1;
    };

    image.key_rotation = static_cast<int>(1 + rng.below(63));
    // Чётные seed'ы используют диспетчер jmp reg, нечётные — jmp [table+idx*8].
    image.dispatcher_style = (seed % 2 == 0) ? 1 : 0;
    image.initial_key = rng.next() | 1ull;

    // --- Таблица семантик: 64 входа, каждая семантика встречается хотя бы раз ---
    std::vector<SemSpec> pool = build_semantic_pool();
    for (std::size_t i = pool.size(); i > 1; --i) {
        std::swap(pool[i - 1], pool[static_cast<std::size_t>(rng.below(i))]);
    }
    std::vector<SemSpec> table(kTableEntries);
    for (int i = 0; i < kTableEntries; ++i) {
        if (i < static_cast<int>(pool.size())) {
            table[static_cast<std::size_t>(i)] = pool[static_cast<std::size_t>(i)];
        } else {
            table[static_cast<std::size_t>(i)] = pool[static_cast<std::size_t>(rng.below(pool.size()))];
        }
    }
    for (int i = kTableEntries - 1; i > 0; --i) {
        std::swap(table[static_cast<std::size_t>(i)],
                  table[static_cast<std::size_t>(rng.below(static_cast<std::uint64_t>(i + 1)))]);
    }

    // --- Байткод ---
    std::vector<std::uint8_t> data(kDataSize, 0);
    const std::uint64_t scratch_va = image.scratch_va;
    const std::uint64_t addr0 = scratch_va + 0x00;
    const std::uint64_t addr2 = scratch_va + 0x10;
    const std::uint64_t addr3 = scratch_va + 0x18;

    auto push_imm64 = [](std::uint64_t value) { return FixtureInsn{VmOp::PushImm64, -1, value, VmCond::E}; };
    auto push_imm32 = [](std::uint64_t value) { return FixtureInsn{VmOp::PushImm32, -1, value, VmCond::E}; };
    auto reg_insn = [](VmOp op, int slot) { return FixtureInsn{op, slot, 0, VmCond::E}; };
    auto simple = [](VmOp op) { return FixtureInsn{op, -1, 0, VmCond::E}; };

    // --- Точка входа 0: линейный байткод, упражняющий большинство операций ---
    {
        FixtureEntryTruth entry;
        entry.stub_va = kImageBase + kStub0Rva;
        entry.vm_entry_va = kImageBase + kVmEntryRva;
        entry.bytecode_rva = kBytecode0Rva;
        entry.bytecode_va = kImageBase + kBytecode0Rva;
        BytecodeEncoder enc;
        enc.table = table;
        enc.rng = &rng;
        enc.key_rotation = image.key_rotation;
        enc.bytecode_va = entry.bytecode_va;
        const std::vector<FixtureInsn> ops = {
            reg_insn(VmOp::PushReg64, slot_of(REG_RCX)),
            reg_insn(VmOp::PushReg64, slot_of(REG_RDX)),
            simple(VmOp::Add64),
            push_imm64(0x1122334455667788ull),
            simple(VmOp::Nor64),
            push_imm32(0xCAFEBABEull),
            reg_insn(VmOp::PushReg32, slot_of(REG_RDX)),
            simple(VmOp::Add32),
            push_imm64(3),
            push_imm64(0x00FF00FF00FF00FFull),
            simple(VmOp::Shl64),
            push_imm64(7),
            push_imm64(0x8000000000000000ull),
            simple(VmOp::Shr64),
            push_imm64(0x9E3779B97F4A7C15ull),
            simple(VmOp::Mul64),
            push_imm64(0x0F0F0F0F0F0F0F0Full),
            simple(VmOp::Nand64),
            push_imm64(7),
            push_imm64(100000),
            simple(VmOp::Div64),
            reg_insn(VmOp::PopReg64, slot_of(REG_R8)),
            reg_insn(VmOp::PopReg64, slot_of(REG_R9)),
            push_imm64(7),
            push_imm64(static_cast<std::uint64_t>(static_cast<std::int64_t>(-100))),
            simple(VmOp::Idiv64),
            reg_insn(VmOp::PopReg64, slot_of(REG_R10)),
            reg_insn(VmOp::PopReg64, slot_of(REG_R11)),
            push_imm64(0x0123456789ABCDEFull),
            push_imm64(0x00FF00FF00FF00FFull),
            push_imm64(8),
            simple(VmOp::Shld64),
            reg_insn(VmOp::PopReg64, slot_of(REG_R12)),
            push_imm64(0x0123456789ABCDEFull),
            push_imm64(0x00FF00FF00FF00FFull),
            push_imm64(8),
            simple(VmOp::Shrd64),
            reg_insn(VmOp::PopReg64, slot_of(REG_R13)),
            push_imm64(3),
            push_imm64(0x12345678ull),
            simple(VmOp::Shl32),
            reg_insn(VmOp::PopReg64, slot_of(REG_R14)),
            push_imm64(0x12345678ull),
            push_imm64(0x0F0F0F0Full),
            simple(VmOp::Nand32),
            reg_insn(VmOp::PopReg64, slot_of(REG_R15)),
            push_imm64(1),
            push_imm64(0x80000000ull),
            simple(VmOp::Shr32),
            reg_insn(VmOp::PopReg64, slot_of(REG_R8)),
            push_imm64(7),
            push_imm64(9),
            simple(VmOp::Mul32),
            reg_insn(VmOp::PopReg64, slot_of(REG_R9)),
            reg_insn(VmOp::PopReg64, slot_of(REG_RAX)),
            simple(VmOp::PushVSP),
            simple(VmOp::PopVSP),
            push_imm64(0x13579BDF2468ACE0ull),
            reg_insn(VmOp::PopReg32, slot_of(REG_RBX)),
            push_imm64(0x100),
            simple(VmOp::PopFlags),
            simple(VmOp::PushFlags),
            reg_insn(VmOp::PopReg64, slot_of(REG_RSI)),
            reg_insn(VmOp::PushReg64, slot_of(REG_RAX)),
            push_imm64(addr0),
            simple(VmOp::WriteMem64),
            push_imm64(addr0),
            simple(VmOp::ReadMem64),
            push_imm64(addr2),
            reg_insn(VmOp::PopReg64, slot_of(REG_RDI)),
            reg_insn(VmOp::PushReg64, slot_of(REG_RSI)),
            reg_insn(VmOp::PushReg64, slot_of(REG_RDI)),
            simple(VmOp::Nor32),
            reg_insn(VmOp::PopReg64, slot_of(REG_RCX)),
            FixtureInsn{VmOp::SetKey64, -1, rng.next() | 1ull, VmCond::E},
            simple(VmOp::VmExit),
        };
        const std::uint64_t start_vip = enc.bytecode_va;
        std::uint64_t key_prev = image.initial_key;
        for (const FixtureInsn& insn : ops) {
            enc.append(insn, key_prev);
        }
        FixtureTruthBlock block;
        block.start_vip = start_vip;
        block.end_vip = enc.bytecode_va + enc.buf.size();
        block.terminator = VmOp::VmExit;
        entry.ops = enc.truth_ops;
        entry.blocks.push_back(block);
        entry.first_handler_key = enc.first_handler_key;
        std::memcpy(data.data() + (kBytecode0Rva - kDataRva), enc.buf.data(), enc.buf.size());
        image.entries.push_back(entry);
    }

    // --- Точка входа 1: Jcc, слияние ветвей через vSetKey64 (нормализация ключа) ---
    {
        FixtureEntryTruth entry;
        entry.stub_va = kImageBase + kStub1Rva;
        entry.vm_entry_va = kImageBase + kVmEntryRva;
        entry.bytecode_rva = kBytecode1Rva;
        entry.bytecode_va = kImageBase + kBytecode1Rva;
        const VmCond cond = static_cast<VmCond>(rng.below(16));
        const std::uint64_t join_key = rng.next() | 1ull;
        std::vector<FixtureInsn> blockA = {
            reg_insn(VmOp::PushReg64, slot_of(REG_RCX)),
            reg_insn(VmOp::PushReg64, slot_of(REG_RDX)),
            simple(VmOp::Add64),
            push_imm64(0),
            FixtureInsn{VmOp::Jcc, -1, 0, cond},
        };
        std::vector<FixtureInsn> blockB = {
            simple(VmOp::PushFlags),
            reg_insn(VmOp::PopReg64, slot_of(REG_RBX)),
            push_imm64(0x1111222233334444ull),
            push_imm64(addr2),
            simple(VmOp::WriteMem64),
            push_imm64(addr2),
            simple(VmOp::ReadMem64),
            reg_insn(VmOp::PopReg64, slot_of(REG_RAX)),
            push_imm64(0),
            simple(VmOp::Jmp),
        };
        std::vector<FixtureInsn> blockC = {
            push_imm64(0xAAAABBBBCCCCDDDDull),
            push_imm64(addr3),
            simple(VmOp::WriteMem64),
            push_imm64(addr3),
            simple(VmOp::ReadMem64),
            reg_insn(VmOp::PopReg64, slot_of(REG_RAX)),
            FixtureInsn{VmOp::SetKey64, -1, 0, VmCond::E},  // ключ подбирается в цикле ниже
            push_imm64(0),
            simple(VmOp::Jmp),
        };
        std::vector<FixtureInsn> blockD = {
            FixtureInsn{VmOp::SetKey64, -1, join_key, VmCond::E},
            reg_insn(VmOp::PushReg64, slot_of(REG_RAX)),
            simple(VmOp::PushFlags),
            reg_insn(VmOp::PopReg64, slot_of(REG_RDX)),
            push_imm64(0xCAFE),
            simple(VmOp::Add64),
            reg_insn(VmOp::PopReg64, slot_of(REG_RCX)),
            reg_insn(VmOp::PopReg64, slot_of(REG_RBX)),
            simple(VmOp::VmExit),
        };

        // Раскладка: A, B, C, D; A проваливается в B, цель A — C, B и C прыгают в D.
        const int sizeA = block_size(blockA);
        const int sizeB = block_size(blockB);
        const int sizeC = block_size(blockC);
        const int sizeD = block_size(blockD);
        const int offA = 0;
        const int offB = offA + sizeA;
        const int offC = offB + sizeB;
        const int offD = offC + sizeC;
        const std::uint64_t vaC = entry.bytecode_va + static_cast<std::uint64_t>(offC);
        const std::uint64_t vaD = entry.bytecode_va + static_cast<std::uint64_t>(offD);
        blockA[3].imm = vaC;
        blockB[8].imm = vaD;
        blockC[7].imm = vaD;

        BytecodeEncoder enc;
        enc.table = table;
        enc.rng = &rng;
        enc.key_rotation = image.key_rotation;
        enc.bytecode_va = entry.bytecode_va;
        auto append_block = [&](BytecodeEncoder& encoder, const std::vector<FixtureInsn>& ops, std::uint64_t& key) {
            for (const FixtureInsn& insn : ops) {
                encoder.append(insn, key);
            }
        };
        std::uint64_t key = image.initial_key;
        append_block(enc, blockA, key);
        const std::uint64_t key_after_a = key;  // ключ на входе в обработчик Jcc
        append_block(enc, blockB, key);
        const std::uint64_t key_after_b = key;  // ключ на входе в Jmp ветки B
        // Ветвь C подбирается так, чтобы ключ на её Jmp совпал с ключом ветки B
        // по младшим 6 битам: тогда опкод vSetKey64 в D декодируется из обеих ветвей.
        bool matched = false;
        int attempts = 0;
        while (!matched && attempts < 200000) {
            ++attempts;
            std::vector<FixtureInsn> block_c_try = blockC;
            block_c_try[6].imm = rng.next() | 1ull;  // ключ vSetKey64 в ветви C
            BytecodeEncoder attempt = enc;
            std::uint64_t key_c = key_after_a;
            append_block(attempt, block_c_try, key_c);
            if ((key_c & 63ull) == (key_after_b & 63ull)) {
                enc = std::move(attempt);
                matched = true;
            }
        }
        if (!matched) {
            throw std::runtime_error("не удалось согласовать младшие 6 бит ключа ветвей B и C");
        }
        std::uint64_t key_d = key_after_b;  // младшие 6 бит совпадают с ключом ветки C
        append_block(enc, blockD, key_d);
        (void)sizeD;

        FixtureTruthBlock ta;
        ta.start_vip = entry.bytecode_va + static_cast<std::uint64_t>(offA);
        ta.end_vip = entry.bytecode_va + static_cast<std::uint64_t>(offB);
        ta.terminator = VmOp::Jcc;
        ta.cond = cond;
        ta.target = vaC;
        ta.fallthrough = entry.bytecode_va + static_cast<std::uint64_t>(offB);
        FixtureTruthBlock tb;
        tb.start_vip = entry.bytecode_va + static_cast<std::uint64_t>(offB);
        tb.end_vip = entry.bytecode_va + static_cast<std::uint64_t>(offC);
        tb.terminator = VmOp::Jmp;
        tb.target = vaD;
        FixtureTruthBlock tc;
        tc.start_vip = entry.bytecode_va + static_cast<std::uint64_t>(offC);
        tc.end_vip = entry.bytecode_va + static_cast<std::uint64_t>(offD);
        tc.terminator = VmOp::Jmp;
        tc.target = vaD;
        FixtureTruthBlock td;
        td.start_vip = entry.bytecode_va + static_cast<std::uint64_t>(offD);
        td.end_vip = entry.bytecode_va + static_cast<std::uint64_t>(offD + sizeD);
        td.terminator = VmOp::VmExit;

        entry.blocks = {ta, tb, tc, td};
        entry.ops = enc.truth_ops;
        entry.first_handler_key = enc.first_handler_key;
        std::memcpy(data.data() + (kBytecode1Rva - kDataRva), enc.buf.data(), enc.buf.size());
        image.entries.push_back(entry);
    }
    // --- Текст: stub'ы, vm_entry, диспетчер, 64 уникальных обработчика ---
    std::vector<int> scratch(registers.begin() + 5, registers.end());
    EmitCtx emit_ctx;
    emit_ctx.roles = roles;
    emit_ctx.flags_slot = image.flags_slot;
    std::memcpy(emit_ctx.slot_to_reg, image.slot_to_reg, sizeof(emit_ctx.slot_to_reg));
    emit_ctx.key_rotation = image.key_rotation;
    emit_ctx.scratch = scratch;

    Asm vm_entry_asm(kImageBase + kVmEntryRva);
    const std::size_t vm_entry_jmp_pos = emit_vm_entry(vm_entry_asm, roles, image.slot_to_reg, kImageBase, image.table_va,
                                                       image.initial_key, scratch[2]);
    std::uint64_t cursor = kVmEntryRva + vm_entry_asm.out.size();
    const std::uint64_t dispatcher_rva = align_up(cursor, 16);
    const Asm dispatcher_asm = emit_dispatcher(kImageBase + dispatcher_rva, roles, image.key_rotation, scratch[0], scratch[1],
                                               image.dispatcher_style);
    cursor = align_up(dispatcher_rva + dispatcher_asm.out.size(), 16);
    emit_ctx.dispatcher_va = kImageBase + dispatcher_rva;
    vm_entry_asm.patch_rel32(vm_entry_jmp_pos, kImageBase + dispatcher_rva);

    std::vector<Asm> handler_asm;
    handler_asm.reserve(kTableEntries);
    image.handlers.reserve(kTableEntries);
    for (int i = 0; i < kTableEntries; ++i) {
        const std::uint64_t handler_va = kImageBase + cursor;
        Asm body(handler_va);
        emit_handler(body, table[static_cast<std::size_t>(i)], emit_ctx, rng);
        cursor = align_up(cursor + body.out.size(), 8);
        handler_asm.push_back(std::move(body));
        FixtureHandlerTruth truth;
        truth.va = handler_va;
        truth.op = table[static_cast<std::size_t>(i)].op;
        truth.cond = table[static_cast<std::size_t>(i)].cond;
        truth.operand = operand_kind_for(truth.op);
        image.handlers.push_back(truth);
    }

    Asm stub0(kImageBase + kStub0Rva);
    stub0.push_imm32(kBytecode0Rva);
    stub0.call_abs(kImageBase + kVmEntryRva);
    stub0.u8(0x31);
    stub0.u8(0xC0);
    stub0.u8(0xC3);
    Asm stub1(kImageBase + kStub1Rva);
    stub1.push_imm32(kBytecode1Rva);
    stub1.call_abs(kImageBase + kVmEntryRva);
    stub1.u8(0x31);
    stub1.u8(0xC0);
    stub1.u8(0xC3);

    std::vector<std::uint8_t> text(kTextSize, 0xCC);
    auto place = [&](const Asm& a) {
        const std::uint64_t offset = a.base_va - kImageBase - kTextRva;
        assert(offset + a.out.size() <= text.size());
        std::memcpy(text.data() + offset, a.out.data(), a.out.size());
    };
    place(vm_entry_asm);
    place(dispatcher_asm);
    place(stub0);
    place(stub1);
    for (const Asm& body : handler_asm) {
        place(body);
    }
    assert(cursor <= kTextRva + kTextSize);

    for (int i = 0; i < kTableEntries; ++i) {
        put64(data, kTableOffset + static_cast<std::size_t>(i) * 8, image.handlers[static_cast<std::size_t>(i)].va);
    }
    image.file = build_pe(text, data, static_cast<std::uint32_t>(rng.next()));
    return image;
}

}  // namespace mcvmp
