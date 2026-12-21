#include "mcvmp/vmp_unpack.h"

#include <algorithm>
#include <cmath>
#include <cstring>

#include "mcvmp/lzma1.h"

namespace mcvmp {
namespace {

std::uint16_t rd16(const std::uint8_t* p) {
    return static_cast<std::uint16_t>(p[0] | (static_cast<std::uint16_t>(p[1]) << 8));
}

std::uint32_t rd32(const std::uint8_t* p) {
    return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) | (static_cast<std::uint32_t>(p[3]) << 24);
}

void wr32(std::uint8_t* p, std::uint32_t v) {
    p[0] = static_cast<std::uint8_t>(v);
    p[1] = static_cast<std::uint8_t>(v >> 8);
    p[2] = static_cast<std::uint8_t>(v >> 16);
    p[3] = static_cast<std::uint8_t>(v >> 24);
}

bool equals_ignore_case(const std::string& a, const char* b) {
    const std::size_t n = std::strlen(b);
    if (a.size() != n) {
        return false;
    }
    for (std::size_t i = 0; i < n; ++i) {
        char ca = a[i];
        char cb = b[i];
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<char>(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<char>(cb - 'A' + 'a');
        if (ca != cb) {
            return false;
        }
    }
    return true;
}

double shannon_entropy(const std::uint8_t* data, std::size_t size) {
    if (size == 0) {
        return 0.0;
    }
    std::uint64_t counts[256] = {};
    for (std::size_t i = 0; i < size; ++i) {
        ++counts[data[i]];
    }
    double entropy = 0.0;
    const double n = static_cast<double>(size);
    for (std::uint64_t c : counts) {
        if (c != 0) {
            const double p = static_cast<double>(c) / n;
            entropy -= p * std::log2(p);
        }
    }
    return entropy;
}

bool section_contains_rva(const PeSection& s, std::uint32_t rva) {
    const std::uint64_t span = std::max(s.virtual_size, s.raw_size);
    return rva >= s.virtual_address && static_cast<std::uint64_t>(rva) < s.virtual_address + span;
}

bool is_virtual_only(const PeSection& s) {
    // IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x80: .bss-секции не считаются упакованными.
    return s.raw_size == 0 && s.raw_offset == 0 && (s.characteristics & 0x80u) == 0;
}

struct PackTable {
    bool found = false;
    std::uint32_t props_rva = 0;
    std::uint32_t props_size = 0;
    std::vector<std::pair<std::uint32_t, std::uint32_t>> chunks;
};

bool locate_pack_table(const PeImage& pe, const VmProtectInfo& info, PackTable& out, std::string* error) {
    out = PackTable{};
    if (info.entry_section_index < 0 || info.entry_section_index >= static_cast<int>(pe.sections.size())) {
        if (error != nullptr) *error = "не найдена секция точки входа";
        return false;
    }
    const PeSection& big = pe.sections[static_cast<std::size_t>(info.entry_section_index)];
    if (big.raw_size == 0 || big.raw_offset + big.raw_size > pe.file.size()) {
        if (error != nullptr) *error = "у секции точки входа нет raw-данных";
        return false;
    }
    std::vector<std::uint32_t> dests;
    for (int i = 0; i < info.entry_section_index; ++i) {
        const PeSection& s = pe.sections[static_cast<std::size_t>(i)];
        if (is_virtual_only(s)) {
            dests.push_back(s.virtual_address);
        }
    }
    if (dests.empty()) {
        if (error != nullptr) *error = "нет virtual-only секций-кандидатов";
        return false;
    }
    const std::uint8_t* base = pe.file.data() + big.raw_offset;
    const std::size_t size = big.raw_size;
    const std::uint64_t va_lo = big.virtual_address;
    const std::uint64_t va_hi = static_cast<std::uint64_t>(big.virtual_address) + big.raw_size;

    for (std::size_t i = 0; i + 8 <= size; ++i) {
        if (rd32(base + i + 4) != dests[0]) {
            continue;
        }
        const std::uint32_t first_packed = rd32(base + i);
        if (first_packed < va_lo || first_packed >= va_hi) {
            continue;
        }
        if (i < 8) {
            continue;
        }
        bool ok = true;
        std::vector<std::pair<std::uint32_t, std::uint32_t>> chunks;
        chunks.reserve(dests.size());
        for (std::size_t k = 0; k < dests.size(); ++k) {
            if (i + k * 8 + 8 > size) {
                ok = false;
                break;
            }
            const std::uint32_t packed = rd32(base + i + k * 8);
            const std::uint32_t dest = rd32(base + i + k * 8 + 4);
            if (dest != dests[k] || packed < va_lo || packed >= va_hi) {
                ok = false;
                break;
            }
            chunks.emplace_back(packed, dest);
        }
        if (!ok) {
            continue;
        }
        const std::uint32_t props_rva = rd32(base + i - 8);
        const std::uint32_t props_size = rd32(base + i - 4);
        if (props_size < 5 || props_size > 64) {
            continue;
        }
        if (pe.rva_ptr(props_rva, 5) == nullptr) {
            continue;
        }
        out.found = true;
        out.props_rva = props_rva;
        out.props_size = props_size;
        out.chunks = std::move(chunks);
        return true;
    }
    if (error != nullptr) *error = "таблица (packed_rva, dest_rva) не найдена в секции точки входа";
    return false;
}

std::uint64_t align_up(std::uint64_t value, std::uint64_t alignment) {
    return (value + alignment - 1) / alignment * alignment;
}

}  // namespace

VmProtectInfo analyze_vmprotect(const PeImage& pe) {
    VmProtectInfo info;
    for (const PeSection& s : pe.sections) {
        if (equals_ignore_case(s.name, ".fptable")) {
            info.has_fptable = true;
        }
    }
    for (std::size_t i = 0; i < pe.sections.size(); ++i) {
        if (section_contains_rva(pe.sections[i], pe.entry_point_rva)) {
            info.entry_section_index = static_cast<int>(i);
            break;
        }
    }
    if (info.entry_section_index >= 0) {
        const PeSection& entry = pe.sections[static_cast<std::size_t>(info.entry_section_index)];
        info.entry_section_name = entry.name;
        if (entry.raw_size != 0 && entry.raw_offset + entry.raw_size <= pe.file.size()) {
            info.entry_entropy = shannon_entropy(pe.file.data() + entry.raw_offset, entry.raw_size);
        }
        for (int i = 0; i < info.entry_section_index; ++i) {
            const PeSection& s = pe.sections[static_cast<std::size_t>(i)];
            if (is_virtual_only(s)) {
                info.virtual_only_sections.push_back(s.name);
            }
        }
        info.packed_3_10 = info.entry_section_index >= 1 && info.virtual_only_sections.size() >= 3 &&
                           entry.raw_size > 0 && (entry.characteristics & 0x20000000u) != 0 &&
                           (entry.characteristics & 0x40000000u) != 0 && info.entry_entropy >= 7.0;
    }
    info.is_vmprotect = info.packed_3_10 || info.has_fptable;
    if (info.packed_3_10) {
        info.summary = "VMProtect: packed (layout 3.10+: virtual-only секции + stub в секции точки входа)";
    } else if (info.has_fptable) {
        info.summary = "VMProtect: признак секции .fptable (non-packed / MinProtection)";
    } else {
        info.summary = "признаки VMProtect (.fptable / packed-3.10+) не обнаружены";
    }
    if (info.packed_3_10) {
        PackTable table;
        std::string ignored;
        if (locate_pack_table(pe, info, table, &ignored)) {
            info.pack_table_found = true;
            info.pack_props_rva = table.props_rva;
            info.pack_props_size = table.props_size;
            info.pack_chunks = std::move(table.chunks);
        }
    }
    return info;
}

bool unpack_vmprotect_packed(const PeImage& pe, UnpackedImage& out, std::string* error) {
    const VmProtectInfo info = analyze_vmprotect(pe);
    if (!info.packed_3_10) {
        if (error != nullptr) *error = "образ не похож на упакованный VMProtect 3.10+";
        return false;
    }
    if (!info.pack_table_found || info.pack_chunks.empty()) {
        if (error != nullptr) *error = "таблица упакованных секций не найдена";
        return false;
    }
    const std::uint8_t* props_ptr = pe.rva_ptr(info.pack_props_rva, 5);
    if (props_ptr == nullptr) {
        if (error != nullptr) *error = "заголовок свойств LZMA вне образа";
        return false;
    }
    LzmaProps props;
    if (!parse_lzma_props(props_ptr, props)) {
        if (error != nullptr) *error = "некорректные свойства LZMA";
        return false;
    }

    std::vector<std::vector<std::uint8_t>> restored(pe.sections.size());
    std::vector<bool> has_restored(pe.sections.size(), false);
    UnpackedImage result;

    for (std::size_t ci = 0; ci < info.pack_chunks.size(); ++ci) {
        const std::uint32_t packed_rva = info.pack_chunks[ci].first;
        const std::uint32_t dest_rva = info.pack_chunks[ci].second;
        const PeSection* src_sec = pe.section_for_rva(packed_rva);
        if (src_sec == nullptr || src_sec->raw_size == 0) {
            if (error != nullptr) *error = "чанк " + std::to_string(ci) + ": packed_rva вне raw-секции";
            return false;
        }
        std::size_t off = 0;
        if (!pe.rva_to_offset(packed_rva, 1, off)) {
            if (error != nullptr) *error = "чанк " + std::to_string(ci) + ": packed_rva не отображается в файл";
            return false;
        }
        const std::size_t end_off = static_cast<std::size_t>(src_sec->raw_offset) + src_sec->raw_size;
        if (off >= end_off || end_off > pe.file.size()) {
            if (error != nullptr) *error = "чанк " + std::to_string(ci) + ": выход за границы секции";
            return false;
        }
        std::vector<std::uint8_t> decoded;
        if (!lzma1_decompress_raw(pe.file.data() + off, end_off - off, props, decoded, 512u * 1024u * 1024u)) {
            if (error != nullptr) *error = "чанк " + std::to_string(ci) + ": ошибка декодирования LZMA1";
            return false;
        }
        int dest_index = -1;
        for (std::size_t i = 0; i < pe.sections.size(); ++i) {
            if (pe.sections[i].virtual_address == dest_rva) {
                dest_index = static_cast<int>(i);
                break;
            }
        }
        if (dest_index < 0) {
            if (error != nullptr) *error = "чанк " + std::to_string(ci) + ": dest_rva не совпадает ни с одной секцией";
            return false;
        }
        restored[static_cast<std::size_t>(dest_index)] = std::move(decoded);
        has_restored[static_cast<std::size_t>(dest_index)] = true;
        result.restored_names.push_back(pe.sections[static_cast<std::size_t>(dest_index)].name);
    }

    if (pe.file.size() < 0x40) {
        if (error != nullptr) *error = "файл слишком мал";
        return false;
    }
    const std::uint32_t lfanew = rd32(pe.file.data() + 0x3C);
    if (static_cast<std::uint64_t>(lfanew) + 24 > pe.file.size()) {
        if (error != nullptr) *error = "e_lfanew вне файла";
        return false;
    }
    const std::size_t coff = static_cast<std::size_t>(lfanew) + 4;
    const std::uint16_t opt_size = rd16(pe.file.data() + coff + 16);
    const std::size_t opt = coff + 20;
    const std::size_t sec_table = opt + opt_size;
    if (opt + 60 > pe.file.size() || sec_table + pe.sections.size() * 40 > pe.file.size()) {
        if (error != nullptr) *error = "заголовки PE усечены";
        return false;
    }
    std::uint32_t file_align = rd32(pe.file.data() + opt + 36);
    if (file_align < 0x200) {
        file_align = 0x200;
    }
    const std::uint32_t headers_size = rd32(pe.file.data() + opt + 60);

    std::vector<std::vector<std::uint8_t>> contents(pe.sections.size());
    for (std::size_t i = 0; i < pe.sections.size(); ++i) {
        const PeSection& s = pe.sections[i];
        if (has_restored[i]) {
            contents[i] = std::move(restored[i]);
        } else if (s.raw_size != 0 && static_cast<std::uint64_t>(s.raw_offset) + s.raw_size <= pe.file.size()) {
            contents[i].assign(pe.file.begin() + s.raw_offset, pe.file.begin() + s.raw_offset + s.raw_size);
        }
    }

    std::vector<std::uint32_t> new_offset(pe.sections.size(), 0);
    std::vector<std::uint32_t> new_size(pe.sections.size(), 0);
    std::uint64_t cursor = headers_size;
    for (std::size_t i = 0; i < pe.sections.size(); ++i) {
        if (contents[i].empty()) {
            continue;
        }
        cursor = align_up(cursor, file_align);
        const std::uint64_t aligned = align_up(contents[i].size(), file_align);
        if (cursor + aligned > 0xFFFFFFFFull) {
            if (error != nullptr) *error = "результат превышает 4 ГБ";
            return false;
        }
        new_offset[i] = static_cast<std::uint32_t>(cursor);
        new_size[i] = static_cast<std::uint32_t>(aligned);
        cursor += aligned;
    }
    result.file.assign(static_cast<std::size_t>(cursor), 0);
    const std::size_t copy_headers = std::min<std::size_t>(headers_size, pe.file.size());
    std::memcpy(result.file.data(), pe.file.data(), copy_headers);
    for (std::size_t i = 0; i < pe.sections.size(); ++i) {
        if (!contents[i].empty()) {
            std::memcpy(result.file.data() + new_offset[i], contents[i].data(), contents[i].size());
        }
        std::uint8_t* hdr = result.file.data() + sec_table + i * 40;
        wr32(hdr + 16, new_size[i]);
        wr32(hdr + 20, new_offset[i]);
    }
    result.sections_restored = static_cast<int>(result.restored_names.size());
    out = std::move(result);
    return true;
}

}  // namespace mcvmp
