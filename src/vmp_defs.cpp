#include "mcvmp/vmp_defs.h"

namespace mcvmp {

const char* vm_op_name(VmOp op) {
    switch (op) {
        case VmOp::PushImm64:
            return "vPushImm64";
        case VmOp::PushImm32:
            return "vPushImm32";
        case VmOp::PushReg64:
            return "vPushReg64";
        case VmOp::PushReg32:
            return "vPushReg32";
        case VmOp::PopReg64:
            return "vPopReg64";
        case VmOp::PopReg32:
            return "vPopReg32";
        case VmOp::Add64:
            return "vAdd64";
        case VmOp::Add32:
            return "vAdd32";
        case VmOp::Nor64:
            return "vNor64";
        case VmOp::Nor32:
            return "vNor32";
        case VmOp::Nand64:
            return "vNand64";
        case VmOp::Nand32:
            return "vNand32";
        case VmOp::Shl64:
            return "vShl64";
        case VmOp::Shr64:
            return "vShr64";
        case VmOp::Shl32:
            return "vShl32";
        case VmOp::Shr32:
            return "vShr32";
        case VmOp::Mul64:
            return "vMul64";
        case VmOp::Mul32:
            return "vMul32";
        case VmOp::Div64:
            return "vDiv64";
        case VmOp::Idiv64:
            return "vIdiv64";
        case VmOp::Shld64:
            return "vShld64";
        case VmOp::Shrd64:
            return "vShrd64";
        case VmOp::SetKey64:
            return "vSetKey64";
        case VmOp::ReadMem64:
            return "vReadMem64";
        case VmOp::WriteMem64:
            return "vWriteMem64";
        case VmOp::PushVSP:
            return "vPushVSP";
        case VmOp::PopVSP:
            return "vPopVSP";
        case VmOp::PushFlags:
            return "vPushFlags";
        case VmOp::PopFlags:
            return "vPopFlags";
        case VmOp::Jmp:
            return "vJmp";
        case VmOp::VmExit:
            return "vVmExit";
        case VmOp::Jcc:
            return "vJcc";
    }
    return "v?";
}

const char* vm_cond_name(VmCond cond) {
    static const char* kNames[16] = {"jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja",
                                     "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg"};
    const int index = static_cast<int>(cond) & 15;
    return kNames[index];
}

const char* operand_kind_name(OperandKind kind) {
    switch (kind) {
        case OperandKind::None:
            return "none";
        case OperandKind::Slot4XorKey:
            return "slot4^k";
        case OperandKind::Slot4Plain:
            return "slot4";
        case OperandKind::Imm64XorKey:
            return "imm64^k";
        case OperandKind::Imm64Plain:
            return "imm64";
        case OperandKind::Imm32XorKey:
            return "imm32^k";
        case OperandKind::Imm32Plain:
            return "imm32";
    }
    return "?";
}

}  // namespace mcvmp
