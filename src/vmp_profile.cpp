#include "vmp_internal.h"

#include <cstdio>

namespace mcvmp {

namespace internal {

bool emulate_vm_entry(const PeImage& pe, const VmEntryPoint& entry, Emulator& out, std::string* error) {
    out = Emulator{};
    load_pe_into_memory(out.mem, pe);
    out.mem.log_accesses = false;

    const std::uint64_t rsp = kEntryInitialRsp;
    for (int reg = 0; reg < 16; ++reg) {
        out.regs.gpr[reg] = (reg == REG_RSP) ? rsp : devirt_reg_sentinel(reg);
    }
    out.regs.rflags = kEntryFlagsSentinel;
    out.regs.rip = entry.vm_entry_va;

    // Кадр вызова: [rsp] = адрес возврата после call vm_entry, [rsp+8] = push imm32 (RVA байткода).
    out.mem.write(rsp, 8, kEntryReturnSentinel);
    out.mem.write(rsp + 8, 8, static_cast<std::uint64_t>(entry.bytecode_rva));

    const EmuStop stop = out.run(5000);
    if (stop.reason != EmuStop::Reason::IndirectJmp) {
        if (error != nullptr) {
            *error = "эмуляция vm_entry не дошла до диспетчера (шагов " + std::to_string(stop.steps) + ")" +
                     (stop.message.empty() ? "" : ": " + stop.message);
        }
        return false;
    }
    return true;
}

}  // namespace internal

namespace {

std::string hex64(std::uint64_t value) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "0x%llX", static_cast<unsigned long long>(value));
    return buffer;
}

bool is_executable_va(const PeImage& pe, std::uint64_t va) {
    std::uint32_t rva = 0;
    return pe.va_to_rva(va, rva) && pe.is_executable_rva(rva);
}

bool valid_handler_table(const Emulator& emu, const PeImage& pe, std::uint64_t table_va) {
    std::uint32_t rva = 0;
    if (!pe.va_to_rva(table_va, rva) || pe.rva_ptr(rva, 64 * 8) == nullptr) {
        return false;
    }
    for (int i = 0; i < 64; ++i) {
        const std::uint64_t target = emu.mem.peek(table_va + static_cast<std::uint64_t>(i) * 8, 8);
        if (!is_executable_va(pe, target)) {
            return false;
        }
    }
    return true;
}

}  // namespace

bool discover_profile(const PeImage& pe, const VmEntryPoint& entry, VmProfile& out, std::string* error) {
    Emulator emu;
    if (!internal::emulate_vm_entry(pe, entry, emu, error)) {
        return false;
    }
    const EmuStop& stop = emu.stop;
    VmProfile profile;
    profile.slot_to_reg.fill(-1);

    // --- VIP: значение равно ImageBase + RVA байткода ---
    const std::uint64_t bytecode_va = pe.image_base + entry.bytecode_rva;
    int reg_vip = -1;
    for (int reg = 0; reg < 16; ++reg) {
        if (reg == REG_RSP) {
            continue;
        }
        if (emu.regs.gpr[reg] == bytecode_va) {
            if (reg_vip != -1) {
                if (error != nullptr) {
                    *error = "несколько регистров указывают на начало байткода";
                }
                return false;
            }
            reg_vip = reg;
        }
    }
    if (reg_vip == -1) {
        if (error != nullptr) {
            *error = "не найден VIP: ни один регистр не равен ImageBase+RVA(" + hex64(entry.bytecode_rva) + ") = " +
                     hex64(bytecode_va);
        }
        return false;
    }

    // --- CTX: регистр, равный RSP; память по нему содержит сохранённые сентинелы ---
    int reg_ctx = -1;
    std::uint64_t ctx_addr = 0;
    for (int reg = 0; reg < 16; ++reg) {
        if (reg == REG_RSP) {
            continue;
        }
        if (emu.regs.gpr[reg] != emu.regs.gpr[REG_RSP]) {
            continue;
        }
        bool valid = true;
        for (int slot = 0; slot < 15 && valid; ++slot) {
            const std::uint64_t value = emu.mem.peek(emu.regs.gpr[reg] + static_cast<std::uint64_t>(slot) * 8, 8);
            bool matched = false;
            for (int candidate = 0; candidate < 16; ++candidate) {
                if (candidate == REG_RSP) {
                    continue;
                }
                if (value == internal::devirt_reg_sentinel(candidate)) {
                    matched = true;
                    break;
                }
            }
            valid = matched;
        }
        if (valid) {
            const std::uint64_t flags_value = emu.mem.peek(emu.regs.gpr[reg] + 15 * 8, 8);
            valid = flags_value == internal::kEntryFlagsSentinel;
        }
        if (valid) {
            if (reg_ctx != -1) {
                if (error != nullptr) {
                    *error = "несколько кандидатов на роль CTX";
                }
                return false;
            }
            reg_ctx = reg;
            ctx_addr = emu.regs.gpr[reg];
        }
    }
    if (reg_ctx == -1) {
        if (error != nullptr) {
            *error = "не найден CTX: регистр, равный RSP и указывающий на сохранённые регистры";
        }
        return false;
    }

    // Раскладка слотов контекста по сентинелам исходных регистров.
    int flags_slot = -1;
    for (int slot = 0; slot < 16; ++slot) {
        const std::uint64_t value = emu.mem.peek(ctx_addr + static_cast<std::uint64_t>(slot) * 8, 8);
        if (value == internal::kEntryFlagsSentinel) {
            flags_slot = slot;
            profile.slot_to_reg[static_cast<std::size_t>(slot)] = -1;
            continue;
        }
        int matched = -1;
        for (int candidate = 0; candidate < 16; ++candidate) {
            if (candidate == REG_RSP) {
                continue;
            }
            if (value == internal::devirt_reg_sentinel(candidate)) {
                matched = candidate;
                break;
            }
        }
        if (matched == -1) {
            if (error != nullptr) {
                *error = "слот контекста " + std::to_string(slot) + " не соответствует сохранённому регистру";
            }
            return false;
        }
        profile.slot_to_reg[static_cast<std::size_t>(slot)] = matched;
    }
    if (flags_slot == -1) {
        if (error != nullptr) {
            *error = "в контексте не найден слот флагов";
        }
        return false;
    }

    // --- TABLE: база из инструкции диспетчера (jmp [table + idx*8]) или поиск массива указателей ---
    int reg_table = -1;
    std::uint64_t table_va = 0;
    if (stop.target_from_memory && stop.mem_base_reg >= 0 && stop.mem_base_reg != REG_RSP) {
        const std::uint64_t candidate_va = emu.regs.gpr[stop.mem_base_reg];
        if (valid_handler_table(emu, pe, candidate_va)) {
            reg_table = stop.mem_base_reg;
            table_va = candidate_va;
        }
    }
    if (reg_table == -1) {
        for (int reg = 0; reg < 16; ++reg) {
            if (reg == REG_RSP || reg == reg_vip || reg == reg_ctx) {
                continue;
            }
            const std::uint64_t candidate_va = emu.regs.gpr[reg];
            if (valid_handler_table(emu, pe, candidate_va)) {
                if (reg_table != -1) {
                    if (error != nullptr) {
                        *error = "несколько кандидатов на роль TABLE";
                    }
                    return false;
                }
                reg_table = reg;
                table_va = candidate_va;
            }
        }
    }
    if (reg_table == -1) {
        if (error != nullptr) {
            *error = "не найдена таблица обработчиков";
        }
        return false;
    }

    // --- VSP: указатель в область стека, отличный от RSP/CTX ---
    int reg_vsp = -1;
    for (int reg = 0; reg < 16; ++reg) {
        if (reg == REG_RSP || reg == reg_vip || reg == reg_ctx || reg == reg_table) {
            continue;
        }
        const std::uint64_t value = emu.regs.gpr[reg];
        if (value >= internal::kEntryStackBase && value < internal::kEntryStackBase + internal::kEntryStackSize) {
            if (reg_vsp != -1) {
                if (error != nullptr) {
                    *error = "несколько кандидатов на роль VSP";
                }
                return false;
            }
            reg_vsp = reg;
        }
    }
    if (reg_vsp == -1) {
        if (error != nullptr) {
            *error = "не найден VSP: нет регистра-указателя в область стека";
        }
        return false;
    }

    // --- KEY: регистр, изменение которого меняет цель следующего диспетчера ---
    Emulator baseline = emu;
    const EmuStop baseline_stop = baseline.run(2000);
    if (baseline_stop.reason != EmuStop::Reason::IndirectJmp) {
        if (error != nullptr) {
            *error = "не удалось выполнить первый обработчик для поиска KEY: " + baseline_stop.message;
        }
        return false;
    }
    const std::uint64_t baseline_target = baseline_stop.target;

    std::vector<int> key_candidates;
    for (int reg = 0; reg < 16; ++reg) {
        if (reg == REG_RSP || reg == reg_vip || reg == reg_vsp || reg == reg_ctx || reg == reg_table) {
            continue;
        }
        Emulator probe = emu;
        probe.regs.gpr[reg] ^= 0x1Full;
        const EmuStop probe_stop = probe.run(2000);
        if (probe_stop.reason == EmuStop::Reason::IndirectJmp && probe_stop.target != baseline_target) {
            key_candidates.push_back(reg);
        }
    }
    if (key_candidates.size() != 1) {
        if (error != nullptr) {
            *error = "поиск KEY дал " + std::to_string(key_candidates.size()) + " кандидат(ов)";
        }
        return false;
    }
    const int reg_key = key_candidates[0];

    profile.reg_vip = reg_vip;
    profile.reg_vsp = reg_vsp;
    profile.reg_key = reg_key;
    profile.reg_table = reg_table;
    profile.reg_ctx = reg_ctx;
    profile.flags_slot = flags_slot;
    profile.bytecode_rva = entry.bytecode_rva;
    profile.bytecode_va = bytecode_va;
    profile.table_va = table_va;
    profile.first_handler_va = emu.regs.rip;
    profile.entry_regs = emu.regs;
    for (int i = 0; i < 64; ++i) {
        profile.handler_table[static_cast<std::size_t>(i)] = emu.mem.peek(table_va + static_cast<std::uint64_t>(i) * 8, 8);
    }
    out = profile;
    return true;
}

}  // namespace mcvmp
