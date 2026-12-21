#pragma once

#include <cstdint>

namespace mcvmp {

// Семантика виртуальных инструкций VMProtect-подобной машины (x64).
// Порядок условий Jcc совпадает с кодами x86 (0=O, 1=NO, ... 15=G).
enum class VmOp : std::uint8_t {
    PushImm64 = 0,
    PushImm32,
    PushReg64,
    PushReg32,
    PopReg64,
    PopReg32,
    Add64,
    Add32,
    Nor64,
    Nor32,
    Nand64,
    Nand32,
    Shl64,
    Shr64,
    Shl32,
    Shr32,
    Mul64,
    Mul32,
    Div64,
    Idiv64,
    Shld64,
    Shrd64,
    SetKey64,
    ReadMem64,
    WriteMem64,
    PushVSP,
    PopVSP,
    PushFlags,
    PopFlags,
    Jmp,
    VmExit,
    Jcc
};

enum class VmCond : std::uint8_t {
    O = 0,
    NO,
    B,
    AE,
    E,
    NE,
    BE,
    A,
    S,
    NS,
    P,
    NP,
    L,
    GE,
    LE,
    G
};

enum class OperandKind : std::uint8_t {
    None = 0,
    Slot4XorKey,    // байт операнда: (raw ^ key) & 0x0F — номер слота контекста
    Slot4Plain,     // байт операнда: raw & 0x0F
    Imm64XorKey,    // 8 байт: LE64 ^ key (полный 64-битный ключ)
    Imm64Plain,     // 8 байт: LE64
    Imm32XorKey,    // 4 байта: LE32 ^ (key & 0xFFFFFFFF), результат zero-extend
    Imm32Plain      // 4 байта: LE32, результат zero-extend
};

enum class VmRole : std::uint8_t { Vip = 0, Vsp, Key, Table, Ctx };

const char* vm_op_name(VmOp op);
const char* vm_cond_name(VmCond cond);
const char* operand_kind_name(OperandKind kind);

// Размер машинного представления инструкции ассемблера (опкод + операнды).
inline int vm_insn_size(VmOp op) {
    switch (op) {
        case VmOp::PushImm64:
        case VmOp::SetKey64:
            return 9;
        case VmOp::PushImm32:
            return 5;
        case VmOp::PushReg64:
        case VmOp::PushReg32:
        case VmOp::PopReg64:
        case VmOp::PopReg32:
            return 2;
        default:
            return 1;
    }
}

inline OperandKind operand_kind_for(VmOp op) {
    switch (op) {
        case VmOp::PushReg64:
        case VmOp::PushReg32:
        case VmOp::PopReg64:
        case VmOp::PopReg32:
            return OperandKind::Slot4XorKey;
        case VmOp::PushImm64:
            return OperandKind::Imm64XorKey;
        case VmOp::SetKey64:
            return OperandKind::Imm64Plain;
        case VmOp::PushImm32:
            return OperandKind::Imm32XorKey;
        default:
            return OperandKind::None;
    }
}

}  // namespace mcvmp
