#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "mcvmp/pe_image.h"
#include "mcvmp/vmp_devirt.h"
#include "mcvmp/vmp_unpack.h"
#include "vmp_fixture.h"

namespace {

using namespace mcvmp;

void print_usage() {
    std::printf(
        "mcvmp — статический девиртуализатор VMP3-подобных VM (x64)\n"
        "\n"
        "Команды:\n"
        "  mcvmp scan <file.exe>\n"
        "      найти VM-входы (push imm32; call/jmp vm_entry)\n"
        "  mcvmp devirt <file.exe> [--entry N] [--max-instructions N] [--pseudo]\n"
        "      восстановить профиль VM, классифицировать обработчики и поднять байткод\n"
        "      (--pseudo дополнительно печатает стековую свёртку IR в псевдо-C)\n"
        "  mcvmp detect <file> [ещё файлы...]\n"
        "      признаки VMProtect (.fptable, packed layout 3.10+, таблица чанков)\n"
        "  mcvmp unpack <in.dll> <out.dll>\n"
        "      статически распаковать VMProtect packed-образ (LZMA1-чанки -> PE)\n"
        "  mcvmp transitions <file>\n"
        "      кандидаты VMProtect-стабов: push imm32; call/jmp в другую исполняемую секцию\n"
        "  mcvmp sections <file>\n"
        "      карта секций: флаги, энтропия, original/runtime-кандидат, virtual-only\n"
        "  mcvmp gen-fixture <out.exe> [--seed N]\n"
        "      сгенерировать синтетический защищённый PE для демонстрации\n");
}

bool parse_u64(const char* text, std::uint64_t& out) {
    if (text == nullptr || *text == '\0') {
        return false;
    }
    char* end = nullptr;
    const unsigned long long value = std::strtoull(text, &end, 0);
    if (end == text || *end != '\0') {
        return false;
    }
    out = static_cast<std::uint64_t>(value);
    return true;
}

int cmd_scan(const std::string& path) {
    PeImage pe;
    std::string error;
    if (!pe.parse_file(path, &error)) {
        std::printf("ошибка: %s\n", error.c_str());
        return 1;
    }
    std::string diagnostic;
    const std::vector<VmEntryPoint> entries = scan_vm_entries(pe, &diagnostic);
    std::printf("VM-входов найдено: %zu\n", entries.size());
    for (std::size_t i = 0; i < entries.size(); ++i) {
        const VmEntryPoint& entry = entries[i];
        std::printf("  [%zu] stub 0x%llX -> vm_entry 0x%llX, байткод RVA 0x%X (VA 0x%llX), %s\n", i,
                    static_cast<unsigned long long>(entry.stub_va), static_cast<unsigned long long>(entry.vm_entry_va),
                    entry.bytecode_rva, static_cast<unsigned long long>(pe.image_base + entry.bytecode_rva),
                    entry.tail_opcode == 0xE8 ? "call" : "jmp");
    }
    return 0;
}

int cmd_devirt(const std::string& path, std::uint64_t entry_index, int max_instructions, bool show_pseudo) {
    PeImage pe;
    std::string error;
    if (!pe.parse_file(path, &error)) {
        std::printf("ошибка: %s\n", error.c_str());
        return 1;
    }
    const std::vector<VmEntryPoint> entries = scan_vm_entries(pe);
    if (entries.empty()) {
        std::printf("VM-входы не найдены\n");
        return 1;
    }
    if (entry_index >= entries.size()) {
        std::printf("ошибка: --entry %llu вне диапазона (входов %zu)\n", static_cast<unsigned long long>(entry_index),
                    entries.size());
        return 1;
    }
    const VmEntryPoint& entry = entries[static_cast<std::size_t>(entry_index)];
    std::printf("VM-вход [%llu]: stub 0x%llX -> vm_entry 0x%llX, байткод 0x%llX (RVA 0x%X)\n",
                static_cast<unsigned long long>(entry_index), static_cast<unsigned long long>(entry.stub_va),
                static_cast<unsigned long long>(entry.vm_entry_va),
                static_cast<unsigned long long>(pe.image_base + entry.bytecode_rva), entry.bytecode_rva);

    VmProfile profile;
    if (!discover_profile(pe, entry, profile, &error)) {
        std::printf("ошибка профиля: %s\n", error.c_str());
        return 1;
    }
    ClassifiedTable table;
    if (!classify_table(pe, profile, table, &error)) {
        std::printf("ошибка классификации: %s\n", error.c_str());
        return 1;
    }
    std::printf("обработчиков классифицировано: 64/64\n");
    LiftedEntry lifted;
    if (!lift_entry(pe, entry, profile, table, lifted, &error, max_instructions)) {
        std::printf("ошибка лифтинга: %s\n", error.c_str());
        return 1;
    }
    std::printf("блоков: %zu, инструкций: %d\n", lifted.blocks.size(), lifted.instruction_count);
    print_lifted_entry(lifted, profile, std::cout);
    if (show_pseudo) {
        std::cout << "\n--- псевдо-C ---\n" << lift_to_pseudocode(lifted, profile);
    }
    return 0;
}

int cmd_sections(const std::string& path) {
    PeImage pe;
    std::string error;
    if (!pe.parse_file(path, &error)) {
        std::printf("ошибка: %s\n", error.c_str());
        return 1;
    }
    std::printf("%s\n", path.c_str());
    std::printf("  ImageBase 0x%llX, entry RVA 0x%X, секций: %zu\n",
                static_cast<unsigned long long>(pe.image_base), pe.entry_point_rva, pe.sections.size());
    std::size_t runtime_count = 0;
    for (std::size_t i = 0; i < pe.sections.size(); ++i) {
        const PeSection& s = pe.sections[i];
        std::string flags;
        flags += s.readable ? 'r' : '-';
        flags += s.writable ? 'w' : '-';
        flags += s.executable ? 'x' : '-';
        const double entropy = section_entropy(pe, s);
        const bool runtime = is_runtime_section_candidate(pe, s);
        const bool virtual_only = s.raw_size == 0 && s.raw_offset == 0 && (s.characteristics & 0x80u) == 0;
        if (runtime) {
            ++runtime_count;
        }
        std::printf("  [%2zu] %-10s RVA 0x%08X VSize 0x%08X Raw 0x%08X @0x%08X  %s  энтропия %5.3f  %s%s\n", i,
                    s.name.c_str(), s.virtual_address, s.virtual_size, s.raw_size, s.raw_offset, flags.c_str(), entropy,
                    runtime ? "runtime" : "original", virtual_only ? " virtual-only" : "");
    }
    std::printf("  runtime-кандидатов: %zu\n", runtime_count);
    return 0;
}

int cmd_detect(int argc, char** argv) {
    if (argc < 3) {
        print_usage();
        return 2;
    }
    for (int argi = 2; argi < argc; ++argi) {
        const std::string path = argv[argi];
        PeImage pe;
        std::string error;
        if (!pe.parse_file(path, &error)) {
            std::printf("%s\n  ошибка: %s\n", path.c_str(), error.c_str());
            return 1;
        }
        const VmProtectInfo info = analyze_vmprotect(pe);
        std::printf("%s\n", path.c_str());
        std::printf("  размер: %zu байт; ImageBase 0x%llX; entry RVA 0x%X\n", pe.file.size(),
                    static_cast<unsigned long long>(pe.image_base), pe.entry_point_rva);
        std::printf("  вердикт: %s\n", info.summary.c_str());
        std::printf("  .fptable: %s\n", info.has_fptable ? "да" : "нет");
        if (info.entry_section_index >= 0) {
            std::printf("  секция точки входа: %s (энтропия %.3f, virtual-only до неё: %zu)\n",
                        info.entry_section_name.c_str(), info.entry_entropy, info.virtual_only_sections.size());
        }
        if (!info.virtual_only_sections.empty()) {
            std::printf("  virtual-only секции:");
            for (const std::string& name : info.virtual_only_sections) {
                std::printf(" %s", name.c_str());
            }
            std::printf("\n");
        }
        if (info.packed_3_10) {
            std::printf("  таблица packed-секций: %s\n", info.pack_table_found ? "найдена" : "не найдена");
            if (info.pack_table_found) {
                std::printf("  свойства LZMA: RVA 0x%X (размер %u), чанков %zu\n", info.pack_props_rva,
                            info.pack_props_size, info.pack_chunks.size());
                for (std::size_t i = 0; i < info.pack_chunks.size(); ++i) {
                    std::printf("    [%zu] packed RVA 0x%X -> dest RVA 0x%X\n", i, info.pack_chunks[i].first,
                                info.pack_chunks[i].second);
                }
            }
        }
    }
    return 0;
}

int cmd_unpack(const std::string& in_path, const std::string& out_path) {
    PeImage pe;
    std::string error;
    if (!pe.parse_file(in_path, &error)) {
        std::printf("ошибка: %s\n", error.c_str());
        return 1;
    }
    const VmProtectInfo info = analyze_vmprotect(pe);
    std::printf("вход: %s\n  %s\n", in_path.c_str(), info.summary.c_str());
    UnpackedImage unpacked;
    if (!unpack_vmprotect_packed(pe, unpacked, &error)) {
        std::printf("ошибка распаковки: %s\n", error.c_str());
        return 1;
    }
    std::printf("восстановлено секций: %d (", unpacked.sections_restored);
    for (std::size_t i = 0; i < unpacked.restored_names.size(); ++i) {
        std::printf("%s%s", i == 0 ? "" : ", ", unpacked.restored_names[i].c_str());
    }
    std::printf(")\n");
    std::ofstream out(out_path, std::ios::binary);
    if (!out) {
        std::printf("ошибка: не удалось открыть на запись %s\n", out_path.c_str());
        return 1;
    }
    out.write(reinterpret_cast<const char*>(unpacked.file.data()),
              static_cast<std::streamsize>(unpacked.file.size()));
    if (!out) {
        std::printf("ошибка записи %s\n", out_path.c_str());
        return 1;
    }
    std::printf("записан %s (%zu байт)\n", out_path.c_str(), unpacked.file.size());
    return 0;
}

int cmd_transitions(const std::string& path) {
    PeImage pe;
    std::string error;
    if (!pe.parse_file(path, &error)) {
        std::printf("ошибка: %s\n", error.c_str());
        return 1;
    }
    const std::vector<SectionTransition> transitions = scan_vmp_transitions(pe, &error);
    std::size_t stub_candidates = 0;
    for (const SectionTransition& t : transitions) {
        if (!t.stub_runtime && t.target_runtime) {
            ++stub_candidates;
        }
    }
    std::printf("кандидатов переходов (push imm32; call/jmp в другую исполняемую секцию): %zu\n",
                transitions.size());
    std::printf("из них кандидатов стабов original -> runtime: %zu\n", stub_candidates);
    for (std::size_t i = 0; i < transitions.size(); ++i) {
        const SectionTransition& t = transitions[i];
        std::printf("  [%zu] stub %s RVA 0x%X: push 0x%X; %s -> %s RVA 0x%X  [%s -> %s]\n", i, t.stub_section.c_str(),
                    t.stub_rva, t.imm32, t.opcode == 0xE8 ? "call" : "jmp", t.target_section.c_str(), t.target_rva,
                    t.stub_runtime ? "runtime" : "original", t.target_runtime ? "runtime" : "original");
    }
    return 0;
}

int cmd_gen_fixture(const std::string& path, std::uint64_t seed) {
    const FixtureImage fixture = generate_fixture(seed);
    std::ofstream out(path, std::ios::binary);
    if (!out) {
        std::printf("ошибка: не удалось открыть на запись %s\n", path.c_str());
        return 1;
    }
    out.write(reinterpret_cast<const char*>(fixture.file.data()), static_cast<std::streamsize>(fixture.file.size()));
    if (!out) {
        std::printf("ошибка записи %s\n", path.c_str());
        return 1;
    }
    std::printf("сгенерирован %s: %zu байт, seed %llu, роли vip=%s vsp=%s key=%s table=%s ctx=%s, "
                "диспетчер=%s, обработчиков %zu, входов %zu\n",
                path.c_str(), fixture.file.size(), static_cast<unsigned long long>(seed),
                kRegisterNames[fixture.role_reg[0]], kRegisterNames[fixture.role_reg[1]],
                kRegisterNames[fixture.role_reg[2]], kRegisterNames[fixture.role_reg[3]],
                kRegisterNames[fixture.role_reg[4]],
                fixture.dispatcher_style == 0 ? "jmp [table+idx*8]" : "jmp reg",
                fixture.handlers.size(), fixture.entries.size());
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage();
        return 2;
    }
    const std::string command = argv[1];
    if (command == "scan") {
        if (argc != 3) {
            print_usage();
            return 2;
        }
        return cmd_scan(argv[2]);
    }
    if (command == "devirt") {
        if (argc < 3) {
            print_usage();
            return 2;
        }
        std::uint64_t entry_index = 0;
        std::uint64_t max_instructions = 4096;
        bool show_pseudo = false;
        for (int i = 3; i < argc; ++i) {
            if (std::strcmp(argv[i], "--entry") == 0 && i + 1 < argc) {
                if (!parse_u64(argv[++i], entry_index)) {
                    std::printf("ошибка: некорректное значение --entry\n");
                    return 2;
                }
            } else if (std::strcmp(argv[i], "--max-instructions") == 0 && i + 1 < argc) {
                if (!parse_u64(argv[++i], max_instructions) || max_instructions == 0 || max_instructions > 1000000) {
                    std::printf("ошибка: некорректное значение --max-instructions\n");
                    return 2;
                }
            } else if (std::strcmp(argv[i], "--pseudo") == 0) {
                show_pseudo = true;
            } else {
                print_usage();
                return 2;
            }
        }
        return cmd_devirt(argv[2], entry_index, static_cast<int>(max_instructions), show_pseudo);
    }
    if (command == "detect") {
        return cmd_detect(argc, argv);
    }
    if (command == "unpack") {
        if (argc != 4) {
            print_usage();
            return 2;
        }
        return cmd_unpack(argv[2], argv[3]);
    }
    if (command == "transitions") {
        if (argc != 3) {
            print_usage();
            return 2;
        }
        return cmd_transitions(argv[2]);
    }
    if (command == "sections") {
        if (argc != 3) {
            print_usage();
            return 2;
        }
        return cmd_sections(argv[2]);
    }
    if (command == "gen-fixture") {
        if (argc < 3) {
            print_usage();
            return 2;
        }
        std::uint64_t seed = 1;
        for (int i = 3; i < argc; ++i) {
            if (std::strcmp(argv[i], "--seed") == 0 && i + 1 < argc) {
                if (!parse_u64(argv[++i], seed)) {
                    std::printf("ошибка: некорректный --seed\n");
                    return 2;
                }
            } else {
                print_usage();
                return 2;
            }
        }
        return cmd_gen_fixture(argv[2], seed);
    }
    if (command == "--help" || command == "-h" || command == "help") {
        print_usage();
        return 0;
    }
    print_usage();
    return 2;
}
