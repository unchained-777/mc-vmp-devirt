#include "mcvmp/vmp_devirt.h"

#include <cctype>
#include <cstdio>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace mcvmp {
namespace {

constexpr std::size_t kMaxInlineExpr = 140;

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

class PseudoEmitter {
public:
    PseudoEmitter(std::ostringstream& out, const VmProfile& profile, const std::map<std::uint64_t, int>& labels)
        : out_(out), profile_(profile), labels_(labels) {}

    void begin_block(std::size_t index, std::uint64_t vip) {
        out_ << "L" << index << ":  // VIP " << hex64(vip) << "\n";
    }

    void end_block() {
        out_ << "\n";
        stack_.clear();
        temp_id_ = 0;
        unknown_id_ = 0;
    }

    void process(const LiftedInstruction& insn) {
        switch (insn.op) {
            case VmOp::PushImm64:
                push_expr(hex64(insn.imm));
                break;
            case VmOp::PushImm32:
                push_expr(hex64(insn.imm & 0xFFFFFFFFull));
                break;
            case VmOp::PushReg64:
                push_expr(slot_display(profile_, insn.slot));
                break;
            case VmOp::PushReg32:
                push_expr("(uint32_t)" + slot_display(profile_, insn.slot));
                break;
            case VmOp::PushVSP:
                push_expr("VSP");
                break;
            case VmOp::PushFlags:
                push_expr("vFLAGS");
                break;
            case VmOp::PopReg64:
                assign(slot_display(profile_, insn.slot), pop_expr(), "");
                break;
            case VmOp::PopReg32:
                assign(slot_display(profile_, insn.slot), pop_expr(), "(uint32_t)");
                break;
            case VmOp::PopVSP:
                assign("VSP", pop_expr(), "");
                break;
            case VmOp::PopFlags:
                assign("vFLAGS", pop_expr(), "");
                break;
            case VmOp::ReadMem64: {
                const std::string addr = pop_expr();
                push_expr("*(uint64_t*)(" + addr + ")");
                break;
            }
            case VmOp::WriteMem64: {
                const std::string addr = pop_expr();
                const std::string value = pop_expr();
                emit_line("*(uint64_t*)(" + addr + ") = " + value + ";");
                break;
            }
            case VmOp::Add64:
            case VmOp::Add32:
            case VmOp::Nor64:
            case VmOp::Nor32:
            case VmOp::Nand64:
            case VmOp::Nand32:
            case VmOp::Shl64:
            case VmOp::Shr64:
            case VmOp::Shl32:
            case VmOp::Shr32:
            case VmOp::Mul64:
            case VmOp::Mul32: {
                const std::string a = pop_expr();
                const std::string b = pop_expr();
                std::string expr;
                switch (insn.op) {
                    case VmOp::Add64:
                        expr = "(" + a + " + " + b + ")";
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
                    case VmOp::Nand32:
                        expr = "(uint32_t)~(" + a + " & " + b + ")";
                        break;
                    case VmOp::Shl64:
                        expr = "(" + a + " << (" + b + " & 63))";
                        break;
                    case VmOp::Shr64:
                        expr = "(" + a + " >> (" + b + " & 63))";
                        break;
                    case VmOp::Shl32:
                        expr = "(uint32_t)((uint32_t)(" + a + ") << ((uint32_t)(" + b + ") & 31))";
                        break;
                    case VmOp::Shr32:
                        expr = "(uint32_t)((uint32_t)(" + a + ") >> ((uint32_t)(" + b + ") & 31))";
                        break;
                    case VmOp::Mul32:
                        expr = "(uint32_t)(" + a + " * " + b + ")";
                        break;
                    default:
                        expr = "(" + a + " * " + b + ")";
                        break;
                }
                push_expr(expr);
                break;
            }
            case VmOp::Div64:
            case VmOp::Idiv64: {
                const std::string a = pop_expr();  // делимое (S0)
                const std::string b = pop_expr();  // делитель (S1)
                if (insn.op == VmOp::Div64) {
                    push_expr("vmod64(" + a + ", " + b + ")");
                    push_expr("vdiv64(" + a + ", " + b + ")");
                } else {
                    push_expr("vimod64(" + a + ", " + b + ")");
                    push_expr("vidiv64(" + a + ", " + b + ")");
                }
                break;
            }
            case VmOp::Shld64:
            case VmOp::Shrd64: {
                const std::string count = pop_expr();  // S0
                const std::string src = pop_expr();    // S1
                const std::string dest = pop_expr();   // S2
                push_expr(std::string(insn.op == VmOp::Shld64 ? "vshld64(" : "vshrd64(") + dest + ", " + src + ", " +
                          count + ")");
                break;
            }
            case VmOp::SetKey64:
                emit_line("KEY = " + hex64(insn.imm) + ";  // vSetKey64: нормализация скользящего ключа");
                break;
            case VmOp::Jmp: {
                const std::string target = pop_expr();
                std::string line = "goto " + label_for(insn.target) + ";";
                if (target != hex64(insn.target)) {
                    line += "  // цель: " + target;
                }
                emit_line(line);
                break;
            }
            case VmOp::Jcc: {
                const std::string target = pop_expr();
                std::string line = "if (" + std::string(vm_cond_name(insn.cond)) + ") goto " + label_for(insn.target) +
                                   "; else goto " + label_for(insn.fallthrough) + ";";
                if (target != hex64(insn.target)) {
                    line += "  // цель: " + target;
                }
                emit_line(line);
                break;
            }
            case VmOp::VmExit:
                emit_line("return;  // vVmExit");
                break;
        }
    }

private:
    std::ostringstream& out_;
    const VmProfile& profile_;
    const std::map<std::uint64_t, int>& labels_;
    std::vector<std::string> stack_;
    int temp_id_ = 0;
    int unknown_id_ = 0;

    void emit_line(const std::string& line) { out_ << "  " << line << "\n"; }

    std::string new_temp() { return "t" + std::to_string(temp_id_++); }

    std::string label_for(std::uint64_t vip) const {
        const auto it = labels_.find(vip);
        if (it == labels_.end()) {
            return "L_unknown";
        }
        return "L" + std::to_string(it->second);
    }

    std::string pop_expr() {
        if (stack_.empty()) {
            return "st" + std::to_string(unknown_id_++);
        }
        std::string value = stack_.back();
        stack_.pop_back();
        return value;
    }

    std::string materialize(const std::string& expr) {
        if (expr.size() <= kMaxInlineExpr) {
            return expr;
        }
        const std::string t = new_temp();
        emit_line(t + " = " + expr + ";");
        return t;
    }

    void push_expr(const std::string& expr) {
        stack_.push_back(materialize(expr));
    }

    void assign(const std::string& lhs, const std::string& raw_rhs, const char* cast) {
        std::string rhs = raw_rhs;
        if (rhs.size() + (cast[0] != '\0' ? 10 : 0) > kMaxInlineExpr) {
            rhs = materialize(rhs);
        }
        emit_line(lhs + " = " + cast + rhs + ";");
    }
};

}  // namespace

std::string lift_to_pseudocode(const LiftedEntry& lifted, const VmProfile& profile) {
    std::map<std::uint64_t, int> label_of;
    for (std::size_t i = 0; i < lifted.blocks.size(); ++i) {
        label_of[lifted.blocks[i].start_vip] = static_cast<int>(i);
    }

    std::ostringstream out;
    out << "// псевдо-C (стековая свёртка IR):\n"
           "//   vdiv64/vmod64, vidiv64/vimod64 — частное/остаток (при b == 0 или переполнении 0);\n"
           "//   vshld64/vshrd64 — двойные сдвиги; vXXX — виртуальные регистры;\n"
           "//   tN — временные (для длинных выражений), stN — неизвестный стек VM на входе блока.\n";
    PseudoEmitter emitter(out, profile, label_of);
    for (std::size_t bi = 0; bi < lifted.blocks.size(); ++bi) {
        const LiftedBlock& block = lifted.blocks[bi];
        emitter.begin_block(bi, block.start_vip);
        for (const LiftedInstruction& insn : block.instructions) {
            emitter.process(insn);
        }
        emitter.end_block();
    }
    return out.str();
}

}  // namespace mcvmp
