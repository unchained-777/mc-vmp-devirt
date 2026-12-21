#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include "mcvmp/pe_image.h"
#include "mcvmp/vmp_devirt.h"
#include "vmp_fixture.h"

namespace {

using namespace mcvmp;

int g_failures = 0;

void expect(bool condition, const char* what) {
    if (condition) {
        std::printf("[ ok ] %s\n", what);
    } else {
        std::printf("[FAIL] %s\n", what);
        ++g_failures;
    }
}

void put32(std::vector<std::uint8_t>& bytes, std::size_t offset, std::uint32_t value) {
    for (int i = 0; i < 4; ++i) {
        bytes[offset + static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(value >> (8 * i));
    }
}

}  // namespace

int main(int argc, char** argv) {
    // --- Ошибки разбора PE ---
    {
        PeImage pe;
        std::string error;
        std::vector<std::uint8_t> empty;
        expect(!pe.parse(empty, &error) && !error.empty(), "пустой файл отвергается");

        std::vector<std::uint8_t> garbage(256, 0x90);
        expect(!pe.parse(garbage, &error), "мусор без MZ отвергается");

        const FixtureImage fixture = generate_fixture(1);
        std::vector<std::uint8_t> bad = fixture.file;
        bad[0] = 'X';
        expect(!pe.parse(bad, &error), "испорченная MZ-сигнатура отвергается");

        bad = fixture.file;
        put32(bad, 0x80 + 4 + 20, 0x10B);  // PE32 magic вместо PE32+
        expect(!pe.parse(bad, &error) && error.find("PE32+") != std::string::npos, "PE32 (32-бит) отвергается");

        bad = fixture.file;
        put32(bad, 0x80 + 4 + 20 + 56, 0);  // SizeOfImage = 0
        expect(!pe.parse(bad, &error), "SizeOfImage = 0 отвергается");

        bool all_truncated_rejected = true;
        const std::size_t cut_points[] = {1, 0x3F, 0x40, 0x80, 0x100, 0x3FF, 0x400, 0x1234, 0x4400, 0x8000, 0x83FF};
        for (std::size_t cut : cut_points) {
            std::vector<std::uint8_t> truncated(fixture.file.begin(), fixture.file.begin() + static_cast<std::ptrdiff_t>(cut));
            if (pe.parse(truncated, &error)) {
                std::printf("       неожиданно разобран обрезанный файл длиной %zu\n", cut);
                all_truncated_rejected = false;
            }
        }
        expect(all_truncated_rejected, "обрезанные файлы отвергаются без падения");

        expect(pe.parse(fixture.file, &error), "полный файл фикстуры разбирается");
        expect(pe.sections.size() == 2, "две секции .text и .vmpdata");
        expect(pe.is_executable_rva(fixture.text_rva), ".text исполняемая");
        expect(!pe.is_executable_rva(fixture.data_rva), ".vmpdata не исполняемая");
        expect(pe.rva_ptr(0xFFFFFF00u, 4) == nullptr, "RVA вне образа -> nullptr");
    }

    // --- Сканер VM-входов на фикстуре ---
    {
        const FixtureImage fixture = generate_fixture(7);
        PeImage pe;
        std::string error;
        expect(pe.parse(fixture.file, &error), "фикстура seed 7 разобрана");
        const std::vector<VmEntryPoint> entries = scan_vm_entries(pe);
        expect(entries.size() == 2, "найдены оба VM-входа");
        if (entries.size() == 2) {
            expect(entries[0].tail_opcode == 0xE8 && entries[1].tail_opcode == 0xE8, "хвост call (E8)");
            expect(entries[0].bytecode_rva == fixture.entries[0].bytecode_rva &&
                       entries[1].bytecode_rva == fixture.entries[1].bytecode_rva,
                   "RVA байткода совпали");
            expect(entries[0].vm_entry_va == entries[1].vm_entry_va, "общий vm_entry");
            expect(entries[0].stub_va == pe.image_base + 0x1000 && entries[1].stub_va == pe.image_base + 0x1020,
                   "адреса stub'ов");
        }

        // Вариант push imm32; jmp rel32 (E9).
        std::vector<std::uint8_t> jmp_variant = fixture.file;
        const std::size_t stub0_file_offset = 0x400;  // .text raw 0x400, RVA 0x1000
        jmp_variant[stub0_file_offset + 5] = 0xE9;
        PeImage pe_jmp;
        expect(pe_jmp.parse(jmp_variant, &error), "вариант с jmp разобран");
        const std::vector<VmEntryPoint> jmp_entries = scan_vm_entries(pe_jmp);
        expect(jmp_entries.size() == 2 && jmp_entries[0].tail_opcode == 0xE9, "хвост jmp (E9) распознан");

        // Нулевой RVA байткода -> вход отбрасывается.
        std::vector<std::uint8_t> zero_rva = fixture.file;
        put32(zero_rva, stub0_file_offset + 1, 0);
        PeImage pe_zero;
        pe_zero.parse(zero_rva, &error);
        expect(scan_vm_entries(pe_zero).size() == 1, "вход с RVA байткода 0 отброшен");

        // Цель перехода вне образа -> вход отбрасывается.
        std::vector<std::uint8_t> bad_target = fixture.file;
        put32(bad_target, stub0_file_offset + 6, 0x7FFFFFF0u);
        PeImage pe_bad;
        pe_bad.parse(bad_target, &error);
        expect(scan_vm_entries(pe_bad).size() == 1, "вход с целью вне образа отброшен");

        // Испорченный пролог vm_entry -> оба входа отбрасываются.
        std::vector<std::uint8_t> bad_prologue = fixture.file;
        const std::size_t vm_entry_file_offset = 0x400 + (0x1040 - 0x1000);
        bad_prologue[vm_entry_file_offset] = 0xCC;
        PeImage pe_bad_prologue;
        pe_bad_prologue.parse(bad_prologue, &error);
        expect(scan_vm_entries(pe_bad_prologue).empty(), "вход с неподходящим прологом vm_entry отброшен");
    }

    // --- Ложные срабатывания на обычном PE без VM ---
    {
        // Затираем stub'ы фикстуры: получается валидный PE с обычным кодом без VM-входов.
        std::vector<std::uint8_t> plain = generate_fixture(7).file;
        for (std::size_t offset = 0x400; offset < 0x400 + 0x40; ++offset) {
            plain[offset] = 0xCC;
        }
        PeImage pe_plain;
        std::string error;
        expect(pe_plain.parse(plain, &error), "обычный PE без VM разобран");
        const std::vector<VmEntryPoint> false_positives = scan_vm_entries(pe_plain);
        expect(false_positives.empty(), "на обычном PE без VM-входов ложных срабатываний нет");
    }

    // --- Проверка на собственном бинарнике (на Windows это PE, на Linux — ELF) ---
    if (argc >= 2) {
        PeImage self;
        std::string error;
#ifdef _WIN32
        if (!self.parse_file(argv[1], &error)) {
            std::printf("[FAIL] не удалось разобрать собственный бинарник: %s\n", error.c_str());
            ++g_failures;
        } else {
            const std::vector<VmEntryPoint> false_positives = scan_vm_entries(self);
            if (!false_positives.empty()) {
                std::printf("[FAIL] ложные срабатывания сканера на собственном exe: %zu\n", false_positives.size());
                ++g_failures;
            } else {
                std::printf("[ ok ] на обычном exe (сборка теста) VM-входов не найдено\n");
            }
        }
#else
        // На Linux собственный бинарник — ELF; PE-парсер должен отказать без падения.
        expect(!self.parse_file(argv[1], &error) && !error.empty(), "ELF корректно отвергается PE-парсером");
#endif
    }
#ifdef _WIN32
    else {
        std::printf("[FAIL] не передан путь к собственному exe\n");
        ++g_failures;
    }
#endif

    if (g_failures == 0) {
        std::printf("all pe/scan tests passed\n");
        return 0;
    }
    std::printf("%d failure(s)\n", g_failures);
    return 1;
}
