#include "vmp_fixture.h"

#include <cstdio>
#include <map>
#include <set>
#include <sstream>
#include <string>

#include "mcvmp/pe_image.h"
#include "mcvmp/vmp_devirt.h"
#include "mcvmp/x64_emu.h"

namespace {

using namespace mcvmp;

int g_failures = 0;

void fail(std::uint64_t seed, const std::string& message) {
    std::printf("[FAIL] seed %llu: %s\n", static_cast<unsigned long long>(seed), message.c_str());
    ++g_failures;
}

void check_lift(std::uint64_t seed, const FixtureEntryTruth& truth, const LiftedEntry& lifted) {
    std::map<std::uint64_t, FixtureTruthOp> truth_by_vip;
    for (const FixtureTruthOp& op : truth.ops) {
        truth_by_vip[op.vip] = op;
    }
    std::map<std::uint64_t, FixtureTruthBlock> blocks_by_vip;
    for (const FixtureTruthBlock& block : truth.blocks) {
        blocks_by_vip[block.start_vip] = block;
    }

    if (lifted.blocks.size() != truth.blocks.size()) {
        fail(seed, "число блоков " + std::to_string(lifted.blocks.size()) + " != " + std::to_string(truth.blocks.size()));
    }
    if (lifted.instruction_count != static_cast<int>(truth.ops.size())) {
        fail(seed, "число инструкций " + std::to_string(lifted.instruction_count) + " != " +
                       std::to_string(truth.ops.size()));
    }

    std::set<std::uint64_t> seen;
    std::set<std::uint64_t> seen_blocks;
    for (const LiftedBlock& block : lifted.blocks) {
        const auto truth_block_it = blocks_by_vip.find(block.start_vip);
        if (truth_block_it == blocks_by_vip.end()) {
            fail(seed, "неизвестное начало блока");
            continue;
        }
        if (!seen_blocks.insert(block.start_vip).second) {
            fail(seed, "блок продублирован");
        }
        if (block.instructions.empty()) {
            fail(seed, "пустой блок");
            continue;
        }
        for (const LiftedInstruction& insn : block.instructions) {
            const auto it = truth_by_vip.find(insn.vip);
            if (it == truth_by_vip.end()) {
                fail(seed, "лишняя инструкция по VIP 0x" + std::to_string(insn.vip));
                continue;
            }
            if (!seen.insert(insn.vip).second) {
                fail(seed, "инструкция продублирована по VIP");
            }
            const FixtureTruthOp& want = it->second;
            if (insn.op != want.op) {
                fail(seed, std::string("VIP 0x") + std::to_string(insn.vip) + ": op " + vm_op_name(insn.op) + " != " +
                               vm_op_name(want.op));
                continue;
            }
            switch (want.op) {
                case VmOp::PushReg64:
                case VmOp::PushReg32:
                case VmOp::PopReg64:
                case VmOp::PopReg32:
                    if (insn.slot != want.slot) {
                        fail(seed, "слот не совпал по VIP 0x" + std::to_string(insn.vip));
                    }
                    break;
                case VmOp::PushImm64:
                case VmOp::PushImm32:
                    if (insn.imm != want.imm) {
                        fail(seed, "imm не совпал по VIP 0x" + std::to_string(insn.vip));
                    }
                    break;
                case VmOp::Jcc:
                    if (insn.cond != want.cond) {
                        fail(seed, "условие Jcc не совпало");
                    }
                    break;
                default:
                    break;
            }
        }
        const LiftedInstruction& term = block.instructions.back();
        const FixtureTruthBlock& want_block = truth_block_it->second;
        if (term.op != want_block.terminator) {
            fail(seed, "терминатор блока не совпал");
        }
        if (term.op == VmOp::Jmp && term.target != want_block.target) {
            fail(seed, "цель Jmp не совпала");
        }
        if (term.op == VmOp::Jcc) {
            if (term.target != want_block.target || term.fallthrough != want_block.fallthrough) {
                fail(seed, "цель/fallthrough Jcc не совпали");
            }
        }
    }
    if (seen.size() != truth_by_vip.size()) {
        fail(seed, "покрыто " + std::to_string(seen.size()) + " инструкций из " + std::to_string(truth_by_vip.size()));
    }
}

}  // namespace

int main() {
    bool saw_style[2] = {false, false};
    for (std::uint64_t seed = 1; seed <= 20; ++seed) {
        const FixtureImage fixture = generate_fixture(seed);
        if (fixture.dispatcher_style >= 0 && fixture.dispatcher_style < 2) {
            saw_style[fixture.dispatcher_style] = true;
        }
        PeImage pe;
        std::string error;
        if (!pe.parse(fixture.file, &error)) {
            fail(seed, "PE не разобран: " + error);
            continue;
        }
        if (pe.image_base != fixture.image_base) {
            fail(seed, "ImageBase");
        }
        const std::vector<VmEntryPoint> entries = scan_vm_entries(pe);
        if (entries.size() != fixture.entries.size()) {
            fail(seed, "найдено входов " + std::to_string(entries.size()) + ", ожидалось " +
                           std::to_string(fixture.entries.size()));
            continue;
        }
        for (std::size_t i = 0; i < entries.size(); ++i) {
            if (entries[i].stub_va != fixture.entries[i].stub_va ||
                entries[i].vm_entry_va != fixture.entries[i].vm_entry_va ||
                entries[i].bytecode_rva != fixture.entries[i].bytecode_rva) {
                fail(seed, "параметры VM-входа " + std::to_string(i) + " не совпали");
            }
        }
        const std::uint8_t* table_ptr = pe.va_ptr(fixture.table_va, 64 * 8);
        if (table_ptr == nullptr) {
            fail(seed, "таблица не найдена в образе");
            continue;
        }
        for (int i = 0; i < 64; ++i) {
            std::uint64_t va = 0;
            for (int b = 0; b < 8; ++b) {
                va |= static_cast<std::uint64_t>(table_ptr[i * 8 + b]) << (8 * b);
            }
            if (va != fixture.handlers[static_cast<std::size_t>(i)].va) {
                fail(seed, "таблица[" + std::to_string(i) + "] не совпала");
                break;
            }
        }
        for (const FixtureHandlerTruth& h : fixture.handlers) {
            std::uint32_t rva = 0;
            if (!pe.va_to_rva(h.va, rva) || !pe.is_executable_rva(rva)) {
                fail(seed, "обработчик вне .text");
                break;
            }
        }

        for (std::size_t i = 0; i < entries.size(); ++i) {
            VmProfile profile;
            std::string perr;
            if (!discover_profile(pe, entries[i], profile, &perr)) {
                fail(seed, "discover_profile(" + std::to_string(i) + "): " + perr);
                continue;
            }
            if (profile.reg_vip != fixture.role_reg[0] || profile.reg_vsp != fixture.role_reg[1] ||
                profile.reg_key != fixture.role_reg[2] || profile.reg_table != fixture.role_reg[3] ||
                profile.reg_ctx != fixture.role_reg[4]) {
                fail(seed, "роли регистров не совпали");
            }
            if (profile.flags_slot != fixture.flags_slot) {
                fail(seed, "flags_slot");
            }
            for (int slot = 0; slot < 16; ++slot) {
                if (profile.slot_to_reg[static_cast<std::size_t>(slot)] != fixture.slot_to_reg[slot]) {
                    fail(seed, "slot_to_reg[" + std::to_string(slot) + "]");
                    break;
                }
            }
            if (profile.entry_regs.gpr[profile.reg_key] != fixture.entries[i].first_handler_key) {
                fail(seed, "ключ на входе в первый обработчик");
            }
            if (profile.table_va != fixture.table_va || profile.bytecode_va != fixture.entries[i].bytecode_va) {
                fail(seed, "table_va/bytecode_va");
            }

            ClassifiedTable classified;
            std::string cerr;
            if (!classify_table(pe, profile, classified, &cerr)) {
                fail(seed, "classify_table: " + cerr);
                continue;
            }
            if (i == 0) {
                for (int idx = 0; idx < 64; ++idx) {
                    const HandlerInfo& got = classified.handlers[static_cast<std::size_t>(idx)];
                    const FixtureHandlerTruth& want = fixture.handlers[static_cast<std::size_t>(idx)];
                    if (!got.valid || got.op != want.op || got.operand != want.operand ||
                        (want.op == VmOp::Jcc && got.cond != want.cond)) {
                        fail(seed, "handler[" + std::to_string(idx) + "] классифицирован неверно: " +
                                       vm_op_name(got.op) + " вместо " + vm_op_name(want.op));
                        break;
                    }
                }
            }

            LiftedEntry lifted;
            std::string lerr;
            if (!lift_entry(pe, entries[i], profile, classified, lifted, &lerr)) {
                fail(seed, "lift_entry(" + std::to_string(i) + "): " + lerr);
                continue;
            }
            check_lift(seed, fixture.entries[i], lifted);
            {
                const std::string pseudo = lift_to_pseudocode(lifted, profile);
                if (pseudo.find("return;") == std::string::npos || pseudo.find("KEY = 0x") == std::string::npos) {
                    fail(seed, "псевдо-C не содержит return/KEY");
                }
                if (i == 0) {
                    if (pseudo.find("vRAX =") == std::string::npos ||
                        pseudo.find("*(uint64_t*)") == std::string::npos) {
                        fail(seed, "псевдо-C входа 0 не содержит ожидаемых выражений");
                    }
                } else {
                    if (pseudo.find("if (") == std::string::npos || pseudo.find("goto L") == std::string::npos) {
                        fail(seed, "псевдо-C входа 1 не содержит ветвлений/меток");
                    }
                    if (lifted.blocks.size() != 4) {
                        fail(seed, "во входе 1 ожидается 4 блока (join-граф)");
                    }
                    int setkey_count = 0;
                    int exit_count = 0;
                    for (const LiftedBlock& block : lifted.blocks) {
                        for (const LiftedInstruction& insn : block.instructions) {
                            if (insn.op == VmOp::SetKey64) {
                                ++setkey_count;
                            }
                            if (insn.op == VmOp::VmExit) {
                                ++exit_count;
                            }
                        }
                    }
                    if (setkey_count != 2 || exit_count != 1) {
                        fail(seed, "join-граф: ожидаются 2 vSetKey64 и один vVmExit");
                    }
                }
            }

            if (seed == 1 && i == 0) {
                std::ostringstream text;
                print_lifted_entry(lifted, profile, text);
                const std::string listing = text.str();
                if (listing.find("vPushReg64") == std::string::npos ||
                    listing.find("vVmExit") == std::string::npos) {
                    fail(seed, "текстовый листинг не содержит ожидаемых инструкций");
                }
                std::printf("%s\n", listing.c_str());
            }
        }
    }
    if (!saw_style[0] || !saw_style[1]) {
        fail(0, "тесты не покрыли оба варианта диспетчера (jmp [table+idx*8] и jmp reg)");
    }
    if (g_failures == 0) {
        std::printf("all devirt tests passed\n");
        return 0;
    }
    std::printf("%d failure(s)\n", g_failures);
    return 1;
}
