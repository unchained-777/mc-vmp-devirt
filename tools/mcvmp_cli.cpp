#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <unordered_map>
#include <utility>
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
        "  mcvmp probe <file> <rva> [--steps N] [--follow] [--stats]\n"
        "      эмуляционный пробник кода с RVA в синтетическом окружении (GPR=0,\n"
        "      стек 0x10000000); ret внутри исполняемых секций образа продолжаются,\n"
        "      --follow продолжает и косвенные jmp внутри исполняемых секций,\n"
        "      --stats печатает статистику переходов и топ целей косвенных jmp\n"
        "  mcvmp stubs <file> [--steps N]\n"
        "      пробник всех кандидатов transitions: dispatch / wild-transfer / limit /\n"
        "      unsupported / error\n"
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

const char* probe_outcome_label(StubProbeOutcome outcome) {
    switch (outcome) {
        case StubProbeOutcome::Dispatch:
            return "dispatch";
        case StubProbeOutcome::WildTransfer:
            return "wild-transfer";
        case StubProbeOutcome::Limit:
            return "limit";
        case StubProbeOutcome::Unsupported:
            return "unsupported";
        case StubProbeOutcome::Error:
            return "error";
    }
    return "?";
}

const char* emu_reason_label(EmuStop::Reason reason) {
    switch (reason) {
        case EmuStop::Reason::None:
            return "none";
        case EmuStop::Reason::IndirectJmp:
            return "indirect-jmp";
        case EmuStop::Reason::Ret:
            return "ret";
        case EmuStop::Reason::Limit:
            return "limit";
        case EmuStop::Reason::Halt:
            return "halt";
        case EmuStop::Reason::Unsupported:
            return "unsupported";
        case EmuStop::Reason::MemoryError:
            return "memory-error";
        case EmuStop::Reason::DivError:
            return "div-error";
    }
    return "?";
}

int cmd_probe(const std::string& path, std::uint32_t rva, std::uint64_t max_steps, bool follow, bool stats) {
    PeImage pe;
    std::string error;
    if (!pe.parse_file(path, &error)) {
        std::printf("ошибка: %s\n", error.c_str());
        return 1;
    }
    std::printf("probe %s: старт RVA 0x%X (VA 0x%llX), ImageBase 0x%llX, лимит %llu шагов, follow=%s\n",
                path.c_str(), rva, static_cast<unsigned long long>(pe.image_base + rva),
                static_cast<unsigned long long>(pe.image_base), static_cast<unsigned long long>(max_steps),
                follow ? "да" : "нет");
    const StubProbeResult r = probe_stub(pe, rva, max_steps, follow);
    if (!r.ran) {
        std::printf("  не запущен: %s\n", r.message.c_str());
        return 1;
    }
    std::printf("  итог: %s (причина остановки: %s)\n", probe_outcome_label(r.outcome),
                emu_reason_label(r.stop_reason));
    std::printf("  шагов: %llu, продолжено ret внутри исполняемых секций: %d, продолжено косвенных jmp: %d\n",
                static_cast<unsigned long long>(r.steps), r.chained_rets, r.chained_indirect_jmps);
    if (r.stop_reason == EmuStop::Reason::Ret || r.stop_reason == EmuStop::Reason::IndirectJmp) {
        const char* kind = r.stop_reason == EmuStop::Reason::Ret ? "ret" : "indirect jmp";
        if (r.target_in_image) {
            std::printf("  %s -> VA 0x%llX (RVA 0x%X, секция %s, %s)\n", kind,
                        static_cast<unsigned long long>(r.target), r.target_rva, r.target_section.c_str(),
                        r.target_executable ? "исполняемая" : "не исполняемая");
        } else {
            std::printf("  %s -> VA 0x%llX (вне образа)\n", kind, static_cast<unsigned long long>(r.target));
        }
    } else {
        std::uint32_t stop_rva = 0;
        if (pe.va_to_rva(r.final_regs.rip, stop_rva)) {
            std::printf("  RIP: RVA 0x%X (VA 0x%llX)\n", stop_rva,
                        static_cast<unsigned long long>(r.final_regs.rip));
        } else {
            std::printf("  RIP: VA 0x%llX\n", static_cast<unsigned long long>(r.final_regs.rip));
        }
        if (!r.message.empty()) {
            std::printf("  детали: %s\n", r.message.c_str());
        }
    }
    if (stats) {
        std::size_t ret_count = 0, jmp_count = 0;
        std::unordered_map<std::uint64_t, int> jmp_counts;
        for (const ProbeTransfer& transfer : r.transfers) {
            if (transfer.is_ret) {
                ++ret_count;
            } else {
                ++jmp_count;
                jmp_counts[transfer.target] += 1;
            }
        }
        std::printf("  переходов: %zu (ret %zu, косвенных jmp %zu), уникальных целей jmp: %zu\n",
                    r.transfers.size(), ret_count, jmp_count, jmp_counts.size());
        std::printf("  покрытие: уникальных RIP %llu, страниц кода %zu\n",
                    static_cast<unsigned long long>(r.unique_instruction_count), r.visited_pages);
        std::vector<std::pair<std::uint64_t, int>> top(jmp_counts.begin(), jmp_counts.end());
        std::sort(top.begin(), top.end(), [](const std::pair<std::uint64_t, int>& a,
                                             const std::pair<std::uint64_t, int>& b) {
            if (a.second != b.second) {
                return a.second > b.second;
            }
            return a.first < b.first;
        });
        const std::size_t limit = std::min<std::size_t>(top.size(), 10);
        if (limit != 0) {
            std::printf("  топ целей косвенных jmp:\n");
            for (std::size_t i = 0; i < limit; ++i) {
                std::uint32_t target_rva = 0;
                const PeSection* section = nullptr;
                if (pe.va_to_rva(top[i].first, target_rva)) {
                    section = pe.section_for_rva(target_rva);
                }
                if (section != nullptr) {
                    std::printf("    %3d× 0x%llX  %s RVA 0x%X\n", top[i].second,
                                static_cast<unsigned long long>(top[i].first), section->name.c_str(),
                                target_rva);
                } else {
                    std::printf("    %3d× 0x%llX  (вне образа)\n", top[i].second,
                                static_cast<unsigned long long>(top[i].first));
                }
            }
        }
    }
    return 0;
}

int cmd_stubs(const std::string& path, std::uint64_t max_steps) {
    PeImage pe;
    std::string error;
    if (!pe.parse_file(path, &error)) {
        std::printf("ошибка: %s\n", error.c_str());
        return 1;
    }
    const std::vector<TransitionProbe> reports = probe_transitions(pe, max_steps);
    std::size_t stub_candidates = 0;
    for (const TransitionProbe& report : reports) {
        if (!report.transition.stub_runtime && report.transition.target_runtime) {
            ++stub_candidates;
        }
    }
    std::printf("%s\n", path.c_str());
    std::printf("кандидатов transitions: %zu (original -> runtime: %zu), лимит %llu шагов\n", reports.size(),
                stub_candidates, static_cast<unsigned long long>(max_steps));

    std::size_t dispatch = 0, wild = 0, limit = 0, unsupported = 0, errors = 0, not_run = 0;
    std::size_t dispatch_candidates = 0;
    for (std::size_t i = 0; i < reports.size(); ++i) {
        const SectionTransition& t = reports[i].transition;
        const StubProbeResult& r = reports[i].probe;
        const bool candidate = !t.stub_runtime && t.target_runtime;
        std::printf("  [%2zu] %s 0x%X -> %s 0x%X [%s -> %s]  %s, шагов %llu, ret+%d", i, t.stub_section.c_str(),
                    t.stub_rva, t.target_section.c_str(), t.target_rva, t.stub_runtime ? "runtime" : "original",
                    t.target_runtime ? "runtime" : "original", r.ran ? probe_outcome_label(r.outcome) : "not-run",
                    static_cast<unsigned long long>(r.steps), r.chained_rets);
        if (!r.ran) {
            ++not_run;
            std::printf("; %s\n", r.message.c_str());
            continue;
        }
        switch (r.outcome) {
            case StubProbeOutcome::Dispatch:
                ++dispatch;
                if (candidate) {
                    ++dispatch_candidates;
                }
                break;
            case StubProbeOutcome::WildTransfer:
                ++wild;
                break;
            case StubProbeOutcome::Limit:
                ++limit;
                break;
            case StubProbeOutcome::Unsupported:
                ++unsupported;
                break;
            case StubProbeOutcome::Error:
                ++errors;
                break;
        }
        if (r.stop_reason == EmuStop::Reason::Ret || r.stop_reason == EmuStop::Reason::IndirectJmp) {
            const char* kind = r.stop_reason == EmuStop::Reason::Ret ? "ret" : "indirect jmp";
            if (r.target_in_image) {
                std::printf("; %s -> %s 0x%X%s", kind, r.target_section.c_str(), r.target_rva,
                            r.target_executable ? "" : " (не exec)");
            } else {
                std::printf("; %s -> VA 0x%llX (вне образа)", kind, static_cast<unsigned long long>(r.target));
            }
        }
        std::printf("\n");
        if ((r.outcome == StubProbeOutcome::Unsupported || r.outcome == StubProbeOutcome::Error) &&
            !r.message.empty()) {
            std::printf("       %s\n", r.message.c_str());
        }
    }
    std::printf("итог: dispatch=%zu, wild-transfer=%zu, limit=%zu, unsupported=%zu, error=%zu, not-run=%zu\n",
                dispatch, wild, limit, unsupported, errors, not_run);
    std::printf("dispatch среди original -> runtime: %zu из %zu\n", dispatch_candidates, stub_candidates);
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
    if (command == "probe") {
        if (argc < 4) {
            print_usage();
            return 2;
        }
        std::uint64_t rva = 0;
        std::uint64_t steps = 100000;
        bool follow = false;
        bool stats = false;
        if (!parse_u64(argv[3], rva) || rva > 0xFFFFFFFFull) {
            std::printf("ошибка: некорректный RVA\n");
            return 2;
        }
        for (int i = 4; i < argc; ++i) {
            if (std::strcmp(argv[i], "--steps") == 0 && i + 1 < argc) {
                if (!parse_u64(argv[++i], steps) || steps == 0 || steps > 5000000) {
                    std::printf("ошибка: некорректное значение --steps\n");
                    return 2;
                }
            } else if (std::strcmp(argv[i], "--follow") == 0) {
                follow = true;
            } else if (std::strcmp(argv[i], "--stats") == 0) {
                stats = true;
            } else {
                print_usage();
                return 2;
            }
        }
        return cmd_probe(argv[2], static_cast<std::uint32_t>(rva), steps, follow, stats);
    }
    if (command == "stubs") {
        if (argc < 3) {
            print_usage();
            return 2;
        }
        std::uint64_t steps = 100000;
        for (int i = 3; i < argc; ++i) {
            if (std::strcmp(argv[i], "--steps") == 0 && i + 1 < argc) {
                if (!parse_u64(argv[++i], steps) || steps == 0 || steps > 5000000) {
                    std::printf("ошибка: некорректное значение --steps\n");
                    return 2;
                }
            } else {
                print_usage();
                return 2;
            }
        }
        return cmd_stubs(argv[2], steps);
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
