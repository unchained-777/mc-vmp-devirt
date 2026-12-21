#pragma once

#include <cstdint>
#include <vector>

#include "mcvmp/vmp_defs.h"

namespace mcvmp {

// Генератор синтетического PE-файла, защищённого VM-подобной машиной в духе
// VMProtect 3.x: защищённая функция -> push imm32; call vm_entry, VM-контекст
// на стеке, виртуальный стек, таблица обработчиков, скользящий ключ,
// полиморфные обработчики. Всё, что нужно для проверки девиртуализатора,
// генерируется детерминированно из seed: роли регистров, перестановка слотов
// контекста, содержимое таблицы (64 входа), мутации обработчиков, байткод.

struct FixtureTruthOp {
    std::uint64_t vip = 0;
    VmOp op = VmOp::VmExit;
    int slot = -1;
    std::uint64_t imm = 0;
    VmCond cond = VmCond::E;
};

struct FixtureTruthBlock {
    std::uint64_t start_vip = 0;
    std::uint64_t end_vip = 0;
    VmOp terminator = VmOp::VmExit;
    VmCond cond = VmCond::E;
    std::uint64_t target = 0;
    std::uint64_t fallthrough = 0;
};

struct FixtureEntryTruth {
    std::uint64_t stub_va = 0;
    std::uint64_t vm_entry_va = 0;
    std::uint32_t bytecode_rva = 0;
    std::uint64_t bytecode_va = 0;
    std::uint64_t first_handler_key = 0;
    std::vector<FixtureTruthOp> ops;
    std::vector<FixtureTruthBlock> blocks;
};

struct FixtureHandlerTruth {
    std::uint64_t va = 0;
    VmOp op = VmOp::VmExit;
    VmCond cond = VmCond::E;
    OperandKind operand = OperandKind::None;
};

struct FixtureImage {
    std::vector<std::uint8_t> file;
    std::uint64_t image_base = 0x140000000ull;
    std::uint32_t text_rva = 0x1000;
    std::uint32_t data_rva = 0x5000;
    std::uint64_t table_va = 0;
    std::uint32_t table_rva = 0;
    int role_reg[5] = {};  // индексация по static_cast<int>(VmRole)
    int flags_slot = 15;
    int slot_to_reg[16] = {};  // -1 для слота флагов
    int key_rotation = 0;
    int dispatcher_style = 0;  // 0: jmp [table+idx*8], 1: mov r,[table+idx*8]; jmp r
    std::uint64_t initial_key = 0;
    std::uint64_t scratch_va = 0;
    std::vector<FixtureHandlerTruth> handlers;  // 64 записи таблицы
    std::vector<FixtureEntryTruth> entries;     // 2 точки входа
};

FixtureImage generate_fixture(std::uint64_t seed);

}  // namespace mcvmp
