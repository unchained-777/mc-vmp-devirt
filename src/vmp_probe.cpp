#include "mcvmp/vmp_devirt.h"

#include <unordered_set>
#include <utility>
#include <vector>

namespace mcvmp {
namespace {

constexpr std::uint64_t kProbeStackTop = 0x0000000010000000ull;

struct TargetLocation {
    bool in_image = false;
    bool executable = false;
    std::uint32_t rva = 0;
    std::string section;
};

TargetLocation locate_target(const PeImage& pe, std::uint64_t va) {
    TargetLocation location;
    std::uint32_t rva = 0;
    if (!pe.va_to_rva(va, rva) || !pe.rva_in_image(rva, 1)) {
        return location;
    }
    location.in_image = true;
    location.rva = rva;
    if (const PeSection* section = pe.section_for_rva(rva)) {
        location.section = section->name;
        location.executable = section->executable;
    }
    return location;
}

void fill_target(StubProbeResult& result, const PeImage& pe, std::uint64_t target) {
    const TargetLocation location = locate_target(pe, target);
    result.target = target;
    result.target_in_image = location.in_image;
    result.target_executable = location.executable;
    result.target_rva = location.rva;
    result.target_section = location.section;
}

}  // namespace

StubProbeResult probe_stub(const PeImage& pe, std::uint32_t start_rva, std::uint64_t max_steps,
                           bool follow_indirect) {
    StubProbeResult result;
    if (max_steps == 0) {
        result.message = "лимит шагов равен нулю";
        return result;
    }
    if (!pe.rva_in_image(start_rva, 1) || !pe.is_executable_rva(start_rva)) {
        result.message = "RVA не указывает на исполняемую секцию образа";
        return result;
    }

    Emulator emu;
    load_pe_into_memory(emu.mem, pe);
    for (int i = 0; i < 16; ++i) {
        emu.regs.gpr[i] = 0;
    }
    emu.regs.rflags = 0x202;
    emu.regs.gpr[REG_RSP] = kProbeStackTop;
    emu.regs.rip = pe.image_base + start_rva;
    result.ran = true;

    std::unordered_set<std::uint64_t> unique_rips;
    std::unordered_set<std::uint64_t> executed_pages;
    std::uint64_t total_steps = 0;
    for (;;) {
        if (total_steps >= max_steps) {
            result.outcome = StubProbeOutcome::Limit;
            result.stop_reason = EmuStop::Reason::Limit;
            break;
        }
        unique_rips.insert(emu.regs.rip);
        executed_pages.insert(emu.regs.rip >> 12);
        const EmuStop stop = emu.run(1);
        total_steps += stop.steps;
        if (stop.reason == EmuStop::Reason::Limit) {
            continue;  // обычная инструкция, не переход
        }
        if (stop.reason == EmuStop::Reason::Ret || stop.reason == EmuStop::Reason::IndirectJmp) {
            ProbeTransfer transfer;
            transfer.step = total_steps;
            transfer.target = stop.target;
            transfer.is_ret = (stop.reason == EmuStop::Reason::Ret);
            result.transfers.push_back(transfer);
            const TargetLocation location = locate_target(pe, stop.target);
            fill_target(result, pe, stop.target);
            if (stop.reason == EmuStop::Reason::Ret) {
                if (location.in_image && location.executable) {
                    ++result.chained_rets;
                    emu.regs.rip = stop.target;
                    continue;
                }
                result.outcome = StubProbeOutcome::WildTransfer;
                result.stop_reason = stop.reason;
                break;
            }
            if (follow_indirect && location.in_image && location.executable) {
                ++result.chained_indirect_jmps;
                emu.regs.rip = stop.target;
                continue;
            }
            result.outcome = (location.in_image && location.executable) ? StubProbeOutcome::Dispatch
                                                                        : StubProbeOutcome::WildTransfer;
            result.stop_reason = stop.reason;
            break;
        }
        result.stop_reason = stop.reason;
        result.message = stop.message;
        if (stop.reason == EmuStop::Reason::Limit) {
            result.outcome = StubProbeOutcome::Limit;
        } else if (stop.reason == EmuStop::Reason::Unsupported) {
            result.outcome = StubProbeOutcome::Unsupported;
        } else {
            result.outcome = StubProbeOutcome::Error;
        }
        break;
    }

    result.steps = total_steps;
    result.unique_instruction_count = unique_rips.size();
    result.visited_pages = executed_pages.size();
    result.final_regs = emu.regs;
    return result;
}

std::vector<TransitionProbe> probe_transitions(const PeImage& pe, std::uint64_t max_steps) {
    const std::vector<SectionTransition> transitions = scan_vmp_transitions(pe);
    std::vector<TransitionProbe> reports;
    reports.reserve(transitions.size());
    for (const SectionTransition& transition : transitions) {
        TransitionProbe report;
        report.transition = transition;
        report.probe = probe_stub(pe, transition.stub_rva, max_steps);
        reports.push_back(std::move(report));
    }
    return reports;
}

}  // namespace mcvmp
