#include "vmp_fixture.h"

#include <cstdio>

#include "mcvmp/pe_image.h"
#include "mcvmp/vmp_devirt.h"
#include "mcvmp/x64_emu.h"

int main() {
    using namespace mcvmp;
    int failures = 0;
    for (std::uint64_t seed = 1; seed <= 20; ++seed) {
        const FixtureImage fixture = generate_fixture(seed);
        PeImage pe;
        std::string error;
        if (!pe.parse(fixture.file, &error)) {
            std::printf("[FAIL] seed %llu: PE не разобран: %s\n", static_cast<unsigned long long>(seed), error.c_str());
            ++failures;
            continue;
        }
        if (pe.image_base != fixture.image_base) {
            std::printf("[FAIL] seed %llu: ImageBase\n", static_cast<unsigned long long>(seed));
            ++failures;
        }
        const std::vector<VmEntryPoint> entries = scan_vm_entries(pe);
        if (entries.size() != fixture.entries.size()) {
            std::printf("[FAIL] seed %llu: найдено входов %zu, ожидалось %zu\n", static_cast<unsigned long long>(seed),
                        entries.size(), fixture.entries.size());
            ++failures;
        } else {
            for (std::size_t i = 0; i < entries.size(); ++i) {
                if (entries[i].stub_va != fixture.entries[i].stub_va ||
                    entries[i].vm_entry_va != fixture.entries[i].vm_entry_va ||
                    entries[i].bytecode_rva != fixture.entries[i].bytecode_rva) {
                    std::printf("[FAIL] seed %llu: вход %zu не совпал\n", static_cast<unsigned long long>(seed), i);
                    ++failures;
                }
            }
        }
        // Таблица обработчиков читается из образа и совпадает с истиной.
        const std::uint8_t* table_ptr = pe.va_ptr(fixture.table_va, 64 * 8);
        if (table_ptr == nullptr) {
            std::printf("[FAIL] seed %llu: таблица не найдена в образе\n", static_cast<unsigned long long>(seed));
            ++failures;
        } else {
            for (int i = 0; i < 64; ++i) {
                std::uint64_t va = 0;
                for (int b = 0; b < 8; ++b) {
                    va |= static_cast<std::uint64_t>(table_ptr[i * 8 + b]) << (8 * b);
                }
                if (va != fixture.handlers[static_cast<std::size_t>(i)].va) {
                    std::printf("[FAIL] seed %llu: таблица[%d] = 0x%llX\n", static_cast<unsigned long long>(seed), i,
                                static_cast<unsigned long long>(va));
                    ++failures;
                    break;
                }
            }
        }
        // Все обработчики лежат в исполняемой секции и начинаются с валидного кода.
        for (const FixtureHandlerTruth& h : fixture.handlers) {
            std::uint32_t rva = 0;
            if (!pe.va_to_rva(h.va, rva) || !pe.is_executable_rva(rva)) {
                std::printf("[FAIL] seed %llu: обработчик 0x%llX вне .text\n", static_cast<unsigned long long>(seed),
                            static_cast<unsigned long long>(h.va));
                ++failures;
                break;
            }
        }
        // Профиль VM восстанавливается эмуляцией vm_entry.
        if (entries.size() == fixture.entries.size()) {
            for (std::size_t i = 0; i < entries.size(); ++i) {
                VmProfile profile;
                std::string perr;
                if (!discover_profile(pe, entries[i], profile, &perr)) {
                    std::printf("[FAIL] seed %llu: discover_profile(%zu): %s\n", static_cast<unsigned long long>(seed), i,
                                perr.c_str());
                    ++failures;
                    continue;
                }
                if (profile.reg_vip != fixture.role_reg[0] || profile.reg_vsp != fixture.role_reg[1] ||
                    profile.reg_key != fixture.role_reg[2] || profile.reg_table != fixture.role_reg[3] ||
                    profile.reg_ctx != fixture.role_reg[4]) {
                    std::printf("[FAIL] seed %llu: роли регистров не совпали\n", static_cast<unsigned long long>(seed));
                    ++failures;
                }
                if (profile.flags_slot != fixture.flags_slot) {
                    std::printf("[FAIL] seed %llu: flags_slot\n", static_cast<unsigned long long>(seed));
                    ++failures;
                }
                for (int slot = 0; slot < 16; ++slot) {
                    if (profile.slot_to_reg[static_cast<std::size_t>(slot)] != fixture.slot_to_reg[slot]) {
                        std::printf("[FAIL] seed %llu: slot_to_reg[%d]\n", static_cast<unsigned long long>(seed), slot);
                        ++failures;
                        break;
                    }
                }
                if (profile.entry_regs.gpr[profile.reg_key] != fixture.entries[i].first_handler_key) {
                    std::printf("[FAIL] seed %llu: ключ на входе в первый обработчик\n",
                                static_cast<unsigned long long>(seed));
                    ++failures;
                }
                if (profile.table_va != fixture.table_va || profile.bytecode_va != fixture.entries[i].bytecode_va) {
                    std::printf("[FAIL] seed %llu: table_va/bytecode_va\n", static_cast<unsigned long long>(seed));
                    ++failures;
                }
                if (i == 0) {
                    ClassifiedTable classified;
                    std::string cerr;
                    if (!classify_table(pe, profile, classified, &cerr)) {
                        std::printf("[FAIL] seed %llu: classify_table: %s\n", static_cast<unsigned long long>(seed),
                                    cerr.c_str());
                        ++failures;
                    } else {
                        for (int idx = 0; idx < 64; ++idx) {
                            const HandlerInfo& got = classified.handlers[static_cast<std::size_t>(idx)];
                            const FixtureHandlerTruth& want = fixture.handlers[static_cast<std::size_t>(idx)];
                            if (!got.valid || got.op != want.op || got.operand != want.operand ||
                                (want.op == VmOp::Jcc && got.cond != want.cond)) {
                                std::printf("[FAIL] seed %llu: handler[%d] got %s/%s want %s/%s\n",
                                            static_cast<unsigned long long>(seed), idx, vm_op_name(got.op),
                                            got.op == VmOp::Jcc ? vm_cond_name(got.cond) : operand_kind_name(got.operand),
                                            vm_op_name(want.op),
                                            want.op == VmOp::Jcc ? vm_cond_name(want.cond) : operand_kind_name(want.operand));
                                ++failures;
                                break;
                            }
                        }
                    }
                }
            }
        }
        if (seed == 1) {
            std::printf("seed 1: файл %zu байт, входов %zu, байткод 0: %zu инструкций, байткод 1: %zu инструкций, "
                        "roles: vip=%s vsp=%s key=%s table=%s ctx=%s\n",
                        fixture.file.size(), entries.size(), fixture.entries[0].ops.size(), fixture.entries[1].ops.size(),
                        kRegisterNames[fixture.role_reg[0]], kRegisterNames[fixture.role_reg[1]],
                        kRegisterNames[fixture.role_reg[2]], kRegisterNames[fixture.role_reg[3]],
                        kRegisterNames[fixture.role_reg[4]]);
        }
    }
    if (failures == 0) {
        std::printf("fixture smoke tests passed\n");
        return 0;
    }
    std::printf("%d failure(s)\n", failures);
    return 1;
}
