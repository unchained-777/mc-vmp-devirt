#include "mcvmp/vmp_devirt.h"

#include <cctype>
#include <cstdio>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace mcvmp {
namespace {

std::string hex64(std::uint64_t value) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "0x%llX", static_cast<unsigned long long>(value));
    return buffer;
}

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

std::string lift_to_pseudocode(const LiftedEntry& lifted, const VmProfile& profile) {
    std::map<std::uint64_t, int> label_of;
    for (std::size_t i = 0; i < lifted.blocks.size(); ++i) {
        label_of[lifted.blocks[i].start_vip] = static_cast<int>(i);
    }
    auto label_name = [&](std::uint64_t vip) {
        const auto it = label_of.find(vip);
        if (it == label_of.end()) {
            return std::string("L_unknown");
        }
        return "L" + std::to_string(it->second);
    };

    std::ostringstream out;
    out << "// псевдо-C: vshld64/vshrd64 — двойные сдвиги; деление подразумевает b != 0,\n"
           "// при b == 0 и переполнении результат 0/0; vXXX — виртуальные регистры,\n"
           "// stN — неизвестные значения, уже лежавшие на стеке VM на входе в блок.\n";
    for (std::size_t bi = 0; bi < lifted.blocks.size(); ++bi) {
        const LiftedBlock& block = lifted.blocks[bi];
        out << "L" << bi << ":  // VIP " << hex64(block.start_vip) << "\n";
        std::vector<std::string> stack;  // back() — вершина виртуального стека
        int temp_id = 0;
        int unknown_id = 0;
        auto new_temp = [&]() { return "t" + std::to_string(temp_id++); };
        auto pop_expr = [&]() -> std::string {
            if (stack.empty()) {
                return "st" + std::to_string(unknown_id++);
            }
            std::string value = stack.back();
            stack.pop_back();
            return value;
        };
        auto push_expr = [&](const std::string& value) { stack.push_back(value); };
        auto emit = [&](const std::string& line) { out << "  " << line << "\n"; };

        for (const LiftedInstruction& insn : block.instructions) {
            switch (insn.op) {
                case VmOp::PushImm64:
                    push_expr(hex64(insn.imm));
                    break;
                case VmOp::PushImm32:
                    push_expr(hex64(insn.imm & 0xFFFFFFFFull));
                    break;
                case VmOp::PushReg64:
                    push_expr(slot_display(profile, insn.slot));
                    break;
                case VmOp::PushReg32:
                    push_expr("(uint32_t)" + slot_display(profile, insn.slot));
                    break;
                case VmOp::PushVSP:
                    push_expr("VSP");
                    break;
                case VmOp::PushFlags:
                    push_expr("vFLAGS");
                    break;
                case VmOp::PopReg64:
                    emit(slot_display(profile, insn.slot) + " = " + pop_expr() + ";");
                    break;
                case VmOp::PopReg32:
                    emit(slot_display(profile, insn.slot) + " = (uint32_t)" + pop_expr() + ";");
                    break;
                case VmOp::PopVSP:
                    emit("VSP = " + pop_expr() + ";");
                    break;
                case VmOp::PopFlags:
                    emit("vFLAGS = " + pop_expr() + ";");
                    break;
                case VmOp::ReadMem64: {
                    const std::string addr = pop_expr();
                    const std::string t = new_temp();
                    emit(t + " = *(uint64_t*)(" + addr + ");");
                    push_expr(t);
                    break;
                }
                case VmOp::WriteMem64: {
                    const std::string addr = pop_expr();
                    const std::string value = pop_expr();
                    emit("*(uint64_t*)(" + addr + ") = " + value + ";");
                    break;
                }
                case VmOp::Add64:
                case VmOp::Add32:
                case VmOp::Nor64:
                case VmOp::Nor32:
                case VmOp::Nand64:
                case VmOp::Shl64:
                case VmOp::Shr64:
                case VmOp::Mul64: {
                    const std::string a = pop_expr();
                    const std::string b = pop_expr();
                    const std::string t = new_temp();
                    std::string expr;
                    switch (insn.op) {
                        case VmOp::Add64:
                            expr = a + " + " + b;
                            break;
                        case VmOp::Add32:
                            expr = "(uint32_t)(" + a + " + " + b + ")";
                            break;
                        case VmOp::Nor64:
                            expr = "~(" + a + " | " + b + ")";
                            break;
                        case VmOp::Nor32:
                            expr = "(uint32_t)~(" + a + " | " + b + ")";
                            break;
                        case VmOp::Nand64:
                            expr = "~(" + a + " & " + b + ")";
                            break;
                        case VmOp::Shl64:
                            expr = a + " << (" + b + " & 63)";
                            break;
                        case VmOp::Shr64:
                            expr = a + " >> (" + b + " & 63)";
                            break;
                        default:
                            expr = a + " * " + b;
                            break;
                    }
                    emit(t + " = " + expr + ";");
                    push_expr(t);
                    break;
                }
                case VmOp::Div64:
                case VmOp::Idiv64: {
                    const std::string a = pop_expr();  // делимое (S0)
                    const std::string b = pop_expr();  // делитель (S1)
                    const std::string tq = new_temp();
                    const std::string tr = new_temp();
                    if (insn.op == VmOp::Div64) {
                        emit(tq + " = " + a + " / " + b + ";  // vDiv64: частное (наверху)");
                        emit(tr + " = " + a + " % " + b + ";  // vDiv64: остаток");
                    } else {
                        emit(tq + " = (int64_t)" + a + " / (int64_t)" + b + ";  // vIdiv64: частное");
                        emit(tr + " = (int64_t)" + a + " % (int64_t)" + b + ";  // vIdiv64: остаток");
                    }
                    push_expr(tr);
                    push_expr(tq);
                    break;
                }
                case VmOp::Shld64:
                case VmOp::Shrd64: {
                    const std::string count = pop_expr();  // S0
                    const std::string src = pop_expr();    // S1
                    const std::string dest = pop_expr();   // S2
                    const std::string t = new_temp();
                    emit(t + " = " + (insn.op == VmOp::Shld64 ? "vshld64(" : "vshrd64(") + dest + ", " + src + ", " +
                         count + ");");
                    push_expr(t);
                    break;
                }
                case VmOp::SetKey64:
                    emit("KEY = " + hex64(insn.imm) + ";  // vSetKey64: нормализация скользящего ключа");
                    break;
                case VmOp::Jmp:
                    emit("goto " + label_name(insn.target) + ";");
                    break;
                case VmOp::Jcc:
                    emit("if (" + std::string(vm_cond_name(insn.cond)) + ") goto " + label_name(insn.target) +
                         "; else goto " + label_name(insn.fallthrough) + ";");
                    break;
                case VmOp::VmExit:
                    emit("return;  // vVmExit");
                    break;
            }
        }
        out << "\n";
    }
    return out.str();
}

}  // namespace mcvmp
