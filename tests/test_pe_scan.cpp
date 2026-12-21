#include <cstdint>
#include <cstdio>
#include <cstring>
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

void put16(std::vector<std::uint8_t>& bytes, std::size_t offset, std::uint16_t value) {
    bytes[offset] = static_cast<std::uint8_t>(value);
    bytes[offset + 1] = static_cast<std::uint8_t>(value >> 8);
}

void put64(std::vector<std::uint8_t>& bytes, std::size_t offset, std::uint64_t value) {
    for (int i = 0; i < 8; ++i) {
        bytes[offset + static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(value >> (8 * i));
    }
}

void write_section(std::vector<std::uint8_t>& b, std::size_t off, const char* name, std::uint32_t vsize,
                   std::uint32_t va, std::uint32_t raw_size, std::uint32_t raw_ptr, std::uint32_t chars) {
    std::memcpy(b.data() + off, name, std::strlen(name) > 8 ? 8 : std::strlen(name));
    put32(b, off + 8, vsize);
    put32(b, off + 12, va);
    put32(b, off + 16, raw_size);
    put32(b, off + 20, raw_ptr);
    put32(b, off + 36, chars);
}

// Минимальный PE с тремя исполняемыми секциями для проверки scan_vmp_transitions:
// .text (обычная), .code2 (обычная), .vmp0 (высокоэнтропийная runtime-секция).
std::vector<std::uint8_t> build_two_code_sections_pe() {
    std::vector<std::uint8_t> file(0x400 + 0x200 + 0x200 + 0x400, 0);
    file[0] = 'M';
    file[1] = 'Z';
    put32(file, 0x3C, 0x80);
    std::memcpy(file.data() + 0x80, "PE\0\0", 4);
    const std::size_t coff = 0x84;
    put16(file, coff + 0, 0x8664);
    put16(file, coff + 2, 3);
    put16(file, coff + 16, 0xF0);
    put16(file, coff + 18, 0x0022);
    const std::size_t opt = coff + 20;
    put16(file, opt + 0, 0x20B);
    put32(file, opt + 16, 0x1010);
    put32(file, opt + 20, 0x1000);
    put64(file, opt + 24, 0x140000000ull);
    put32(file, opt + 32, 0x1000);
    put32(file, opt + 36, 0x200);
    put32(file, opt + 56, 0x4000);
    put32(file, opt + 60, 0x400);
    put32(file, opt + 108, 16);
    const std::size_t sec = opt + 0xF0;
    write_section(file, sec + 0, ".text", 0x200, 0x1000, 0x200, 0x400, 0x60000020);
    write_section(file, sec + 40, ".code2", 0x200, 0x2000, 0x200, 0x600, 0x60000020);
    write_section(file, sec + 80, ".vmp0", 0x400, 0x3000, 0x400, 0x800, 0x60000020);
    // Псевдослучайное содержимое .vmp0 -> энтропия около 8.
    std::uint64_t state = 0x9E3779B97F4A7C15ull;
    for (std::size_t i = 0; i < 0x400; ++i) {
        state += 0x9E3779B97F4A7C15ull;
        std::uint64_t z = state;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        file[0x800 + i] = static_cast<std::uint8_t>(z ^ (z >> 31));
    }

    // .text+0x10: push 0x12345678; call .code2+0x10 (RVA 0x2010).
    const std::size_t p = 0x400 + 0x10;
    file[p] = 0x68;
    put32(file, p + 1, 0x12345678);
    file[p + 5] = 0xE8;
    put32(file, p + 6, static_cast<std::uint32_t>(0x2010 - (0x1010 + 10)));
    // .text+0x40: push 0x11111111; jmp .text+0x80 — внутри той же секции, не переход.
    const std::size_t q = 0x400 + 0x40;
    file[q] = 0x68;
    put32(file, q + 1, 0x11111111);
    file[q + 5] = 0xE9;
    put32(file, q + 6, static_cast<std::uint32_t>(0x1080 - (0x1040 + 10)));
    // .text+0x60: push 0x55667788; call .vmp0+0x40 (RVA 0x3040) — original -> runtime.
    const std::size_t r = 0x400 + 0x60;
    file[r] = 0x68;
    put32(file, r + 1, 0x55667788);
    file[r + 5] = 0xE8;
    put32(file, r + 6, static_cast<std::uint32_t>(0x3040 - (0x1060 + 10)));
    return file;
}

// Минимальный PE для эмуляционного пробника: .text (0x1000) и .code2 (0x2000).
std::vector<std::uint8_t> build_probe_pe() {
    std::vector<std::uint8_t> file(0x400 + 0x200 + 0x200, 0);
    file[0] = 'M';
    file[1] = 'Z';
    put32(file, 0x3C, 0x80);
    std::memcpy(file.data() + 0x80, "PE\0\0", 4);
    const std::size_t coff = 0x84;
    put16(file, coff + 0, 0x8664);
    put16(file, coff + 2, 2);
    put16(file, coff + 16, 0xF0);
    put16(file, coff + 18, 0x0022);
    const std::size_t opt = coff + 20;
    put16(file, opt + 0, 0x20B);
    put32(file, opt + 16, 0x1000);
    put32(file, opt + 20, 0x1000);
    put64(file, opt + 24, 0x140000000ull);
    put32(file, opt + 32, 0x1000);
    put32(file, opt + 36, 0x200);
    put32(file, opt + 56, 0x3000);
    put32(file, opt + 60, 0x400);
    put32(file, opt + 108, 16);
    const std::size_t sec = opt + 0xF0;
    write_section(file, sec + 0, ".text", 0x200, 0x1000, 0x200, 0x400, 0x60000020);
    write_section(file, sec + 40, ".code2", 0x200, 0x2000, 0x200, 0x600, 0x60000020);

    auto put = [&](std::uint32_t rva, const std::vector<std::uint8_t>& bytes) {
        const std::size_t off = (rva < 0x2000) ? (0x400 + (rva - 0x1000)) : (0x600 + (rva - 0x2000));
        std::memcpy(file.data() + off, bytes.data(), bytes.size());
    };
    put(0x1010, {0xC3});  // ret -> 0
    put(0x1020, {0x48, 0xB8, 0x10, 0x20, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00, 0x50, 0xC3});  // movabs rax, 0x140002010; push rax; ret
    put(0x1030, {0x48, 0xB8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0xFF, 0xE0});  // movabs rax; jmp rax
    put(0x1050, {0x0F, 0x28, 0xC1});  // movaps xmm0, xmm1 (не поддерживается)
    put(0x1060, {0xEB, 0xFE});        // jmp $
    put(0x1070, {0x48, 0xB8, 0x40, 0x20, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00, 0xFF, 0xE0});  // movabs rax, 0x140002040; jmp rax
    put(0x2010, {0x48, 0xB8, 0x18, 0x20, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00, 0xFF, 0xE0});  // movabs rax, 0x140002018; jmp rax
    put(0x2020, {0xCC});
    put(0x2040, {0x48, 0xB8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0xFF, 0xE0});  // wild jmp
    return file;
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

    // --- Кандидаты VMProtect-переходов (push imm32; call/jmp в другую секцию) ---
    {
        const std::vector<std::uint8_t> bytes = build_two_code_sections_pe();
        PeImage pe;
        std::string error;
        expect(pe.parse(bytes, &error), "двухсекционный PE разобран");
        const std::vector<SectionTransition> transitions = scan_vmp_transitions(pe, &error);
        expect(transitions.size() == 2, "найдено два межсекционных кандидата");
        if (transitions.size() == 2) {
            const SectionTransition& t = transitions[0];
            expect(t.stub_rva == 0x1010 && t.target_rva == 0x2010 && t.imm32 == 0x12345678u && t.opcode == 0xE8,
                   "поля перехода: stub/imm/target/opcode");
            expect(t.stub_section == ".text" && t.target_section == ".code2", "имена секций перехода");
            expect(!t.stub_runtime && !t.target_runtime, "обычные секции не считаются runtime");
            const SectionTransition& u = transitions[1];
            expect(u.stub_rva == 0x1060 && u.target_rva == 0x3040 && u.imm32 == 0x55667788u && u.opcode == 0xE8,
                   "второй переход: stub/imm/target/opcode");
            expect(!u.stub_runtime && u.target_runtime, "original -> runtime определён по энтропии/имени");
            expect(is_runtime_section_candidate(pe, pe.sections[2]) && !is_runtime_section_candidate(pe, pe.sections[0]),
                   "is_runtime_section_candidate: .vmp0 да, .text нет");
            expect(section_entropy(pe, pe.sections[2]) > 7.0 && section_entropy(pe, pe.sections[0]) < 1.0,
                   "section_entropy: .vmp0 высокая, .text низкая");
        }
        const std::vector<SectionTransition> repeated = scan_vmp_transitions(pe);
        expect(repeated.size() == 2, "переход внутри одной секции игнорируется");
    }

    // --- Эмуляционный пробник стабов (probe_stub / probe_transitions) ---
    {
        PeImage pe;
        std::string error;
        const std::vector<std::uint8_t> probe_bytes = build_probe_pe();
        expect(pe.parse(probe_bytes, &error), "PE для пробника разобран");

        StubProbeResult r = probe_stub(pe, 0x1010, 1000);
        expect(r.ran && r.outcome == StubProbeOutcome::WildTransfer && r.stop_reason == EmuStop::Reason::Ret &&
                   r.steps == 1 && r.chained_rets == 0 && r.target == 0 && !r.target_in_image,
               "probe: ret в 0 -> wild-transfer за 1 шаг");
        expect(r.transfers.size() == 1 && r.transfers[0].is_ret && r.transfers[0].step == 1 &&
                   r.transfers[0].target == 0 && r.unique_instruction_count == 1 && r.visited_pages == 1,
               "probe: transfers/покрытие для одного ret");

        r = probe_stub(pe, 0x1020, 1000);
        expect(r.ran && r.outcome == StubProbeOutcome::Dispatch && r.stop_reason == EmuStop::Reason::IndirectJmp &&
                   r.chained_rets == 1 && r.steps == 5 && r.target_in_image && r.target_executable &&
                   r.target_rva == 0x2018 && r.target_section == ".code2",
               "probe: ret-цепочка внутри образа продолжается до косвенного jmp (dispatch)");
        expect(r.transfers.size() == 2 && r.transfers[0].is_ret && r.transfers[0].step == 3 &&
                   r.transfers[0].target == pe.image_base + 0x2010 && !r.transfers[1].is_ret &&
                   r.transfers[1].step == 5 && r.transfers[1].target == pe.image_base + 0x2018 &&
                   r.unique_instruction_count == 5 && r.visited_pages == 2,
               "probe: история переходов (ret+indirect jmp) и уникальные RIP/страницы");

        r = probe_stub(pe, 0x1030, 1000);
        expect(r.ran && r.outcome == StubProbeOutcome::WildTransfer &&
                   r.stop_reason == EmuStop::Reason::IndirectJmp && r.steps == 2 &&
                   r.target == 0x1122334455667788ull && !r.target_in_image && r.chained_rets == 0,
               "probe: косвенный jmp за пределы образа -> wild-transfer");

        r = probe_stub(pe, 0x1050, 1000);
        expect(r.ran && r.outcome == StubProbeOutcome::Unsupported &&
                   r.stop_reason == EmuStop::Reason::Unsupported && r.steps == 1,
               "probe: SSE-инструкция -> unsupported");

        r = probe_stub(pe, 0x1060, 25);
        expect(r.ran && r.outcome == StubProbeOutcome::Limit && r.stop_reason == EmuStop::Reason::Limit &&
                   r.steps == 25,
               "probe: jmp $ упирается в лимит шагов");

        r = probe_stub(pe, 0x1070, 1000);
        expect(r.ran && r.outcome == StubProbeOutcome::Dispatch && r.chained_indirect_jmps == 0 &&
                   r.steps == 2 && r.target_in_image && r.target_rva == 0x2040 && r.target_section == ".code2",
               "probe: без follow останов на первом косвенном jmp (dispatch)");

        r = probe_stub(pe, 0x1070, 1000, true);
        expect(r.ran && r.outcome == StubProbeOutcome::WildTransfer &&
                   r.stop_reason == EmuStop::Reason::IndirectJmp && r.chained_indirect_jmps == 1 &&
                   r.steps == 4 && r.target == 0x1122334455667788ull && !r.target_in_image,
               "probe --follow: косвенный jmp внутри образа продолжается до wild jmp");
        expect(r.transfers.size() == 2 && !r.transfers[0].is_ret && r.transfers[0].step == 2 &&
                   r.transfers[0].target == pe.image_base + 0x2040 && !r.transfers[1].is_ret &&
                   r.transfers[1].step == 4 && r.transfers[1].target == 0x1122334455667788ull &&
                   r.unique_instruction_count == 4 && r.visited_pages == 2,
               "probe --follow: оба косвенных jmp в transfers, покрытие 4 RIP / 2 страницы");

        r = probe_stub(pe, 0x3000, 1000);
        expect(!r.ran && !r.message.empty(), "probe: неисполняемый RVA не запускается");

        const std::vector<std::uint8_t> trans_bytes = build_two_code_sections_pe();
        PeImage pe2;
        expect(pe2.parse(trans_bytes, &error), "PE с переходами разобран (probe_transitions)");
        const std::vector<TransitionProbe> reports = probe_transitions(pe2, 40);
        expect(reports.size() == 2 && reports[0].transition.stub_rva == 0x1010 && reports[0].probe.ran &&
                   reports[0].probe.steps > 0 && reports[0].probe.steps <= 40,
               "probe_transitions: прогоняет кандидатов с лимитом шагов");
    }

    // --- Пробник на фикстуре: стаб -> vm_entry -> диспатчер ---
    {
        const FixtureImage fixture = generate_fixture(3);
        PeImage pe;
        std::string error;
        expect(pe.parse(fixture.file, &error), "фикстура seed 3 разобрана (пробник)");
        const std::vector<VmEntryPoint> entries = scan_vm_entries(pe);
        expect(entries.size() == 2, "пробник: два входа фикстуры");
        if (!entries.empty()) {
            const std::uint32_t stub_rva = static_cast<std::uint32_t>(entries[0].stub_va - pe.image_base);
            const StubProbeResult r = probe_stub(pe, stub_rva, 20000);
            expect(r.ran && r.outcome == StubProbeOutcome::Dispatch && r.target_in_image && r.target_executable &&
                       r.target_section == ".text" && r.target_rva != 0 &&
                       r.stop_reason == EmuStop::Reason::IndirectJmp,
                   "пробник: стаб фикстуры доходит до диспатчера (indirect jmp в .text)");
            expect(!r.transfers.empty() && !r.transfers.back().is_ret && r.transfers.back().step == r.steps &&
                       r.transfers.back().target == r.target && r.unique_instruction_count >= 2 &&
                       r.visited_pages >= 1,
                   "пробник: transfers и покрытие фиксируют переход на диспатчер");
        }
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
