#include "mcvmp/lzma1.h"

#include <algorithm>
#include <cstring>

namespace mcvmp {

bool parse_lzma_props(const std::uint8_t props[5], LzmaProps& out) {
    const std::uint8_t d = props[0];
    if (d >= 9 * 5 * 5) {
        return false;
    }
    out.lc = d % 9;
    const std::uint8_t rest = static_cast<std::uint8_t>(d / 9);
    out.lp = rest % 5;
    out.pb = rest / 5;
    out.dict_size = static_cast<std::uint32_t>(props[1]) | (static_cast<std::uint32_t>(props[2]) << 8) |
                    (static_cast<std::uint32_t>(props[3]) << 16) | (static_cast<std::uint32_t>(props[4]) << 24);
    if (out.dict_size < 4096) {
        out.dict_size = 4096;
    }
    return true;
}

namespace {

constexpr int kNumStates = 12;
constexpr int kNumPosBitsMax = 4;
constexpr int kNumPosStatesMax = 1 << kNumPosBitsMax;
constexpr int kNumLenToPosStates = 4;
constexpr int kNumAlignBits = 4;
constexpr int kStartPosModelIndex = 4;
constexpr int kEndPosModelIndex = 14;
constexpr int kNumFullDistances = 1 << (kEndPosModelIndex >> 1);
constexpr int kMatchMinLen = 2;
constexpr std::uint16_t kProbInit = 1024;

class RangeDecoder {
public:
    RangeDecoder(const std::uint8_t* data, std::size_t size) : data_(data), size_(size) {}

    bool init() {
        if (size_ < 5 || data_[0] != 0) {
            return false;
        }
        range_ = 0xFFFFFFFFu;
        code_ = (static_cast<std::uint32_t>(data_[1]) << 24) | (static_cast<std::uint32_t>(data_[2]) << 16) |
                (static_cast<std::uint32_t>(data_[3]) << 8) | static_cast<std::uint32_t>(data_[4]);
        pos_ = 5;
        ok_ = true;
        return true;
    }

    bool ok() const { return ok_; }

    void normalize() {
        if (range_ < (1u << 24)) {
            if (pos_ >= size_) {
                ok_ = false;
                return;
            }
            range_ <<= 8;
            code_ = (code_ << 8) | data_[pos_++];
        }
    }

    std::uint32_t decodeBit(std::uint16_t& prob) {
        normalize();
        if (!ok_) {
            return 0;
        }
        const std::uint32_t bound = (range_ >> 11) * prob;
        if (code_ < bound) {
            range_ = bound;
            prob = static_cast<std::uint16_t>(prob + ((2048 - prob) >> 5));
            return 0;
        }
        range_ -= bound;
        code_ -= bound;
        prob = static_cast<std::uint16_t>(prob - (prob >> 5));
        return 1;
    }

    std::uint32_t decodeDirectBits(int count) {
        std::uint32_t result = 0;
        for (int i = 0; i < count; ++i) {
            normalize();
            if (!ok_) {
                return result;
            }
            range_ >>= 1;
            result <<= 1;
            if (code_ >= range_) {
                code_ -= range_;
                result |= 1;
            }
        }
        return result;
    }

private:
    const std::uint8_t* data_ = nullptr;
    std::size_t size_ = 0;
    std::size_t pos_ = 0;
    std::uint32_t range_ = 0xFFFFFFFFu;
    std::uint32_t code_ = 0;
    bool ok_ = false;
};

std::uint32_t decodeBitTree(RangeDecoder& rc, std::uint16_t* probs, int bits) {
    std::uint32_t m = 1;
    for (int i = 0; i < bits; ++i) {
        m = (m << 1) | rc.decodeBit(probs[m]);
    }
    return m - (1u << bits);
}

std::uint32_t decodeReverseBitTree(RangeDecoder& rc, std::uint16_t* probs, int bits) {
    std::uint32_t m = 1;
    std::uint32_t symbol = 0;
    for (int i = 0; i < bits; ++i) {
        const std::uint32_t bit = rc.decodeBit(probs[m]);
        m = (m << 1) | bit;
        symbol |= bit << i;
    }
    return symbol;
}

struct LenCoder {
    std::uint16_t choice = kProbInit;
    std::uint16_t choice2 = kProbInit;
    std::uint16_t low[kNumPosStatesMax][8];
    std::uint16_t mid[kNumPosStatesMax][8];
    std::uint16_t high[256];

    void init() {
        choice = kProbInit;
        choice2 = kProbInit;
        for (auto& row : low) {
            for (auto& p : row) p = kProbInit;
        }
        for (auto& row : mid) {
            for (auto& p : row) p = kProbInit;
        }
        for (auto& p : high) p = kProbInit;
    }

    std::uint32_t decode(RangeDecoder& rc, int pos_state) {
        if (rc.decodeBit(choice) == 0) {
            std::uint32_t symbol = 1;
            for (int i = 0; i < 3; ++i) {
                symbol = (symbol << 1) | rc.decodeBit(low[pos_state][symbol]);
            }
            return symbol - 8;  // 0..7
        }
        if (rc.decodeBit(choice2) == 0) {
            std::uint32_t symbol = 1;
            for (int i = 0; i < 3; ++i) {
                symbol = (symbol << 1) | rc.decodeBit(mid[pos_state][symbol]);
            }
            return symbol;  // 8..15
        }
        return decodeBitTree(rc, high, 8) + 16;  // 16..271
    }
};

class LzmaDecoder {
public:
    LzmaDecoder(const LzmaProps& props, std::vector<std::uint8_t>& out, std::size_t max_output)
        : props_(props), out_(out), max_output_(max_output) {
        literal_.assign(static_cast<std::size_t>(0x300) << (props.lc + props.lp), kProbInit);
        for (auto& row : is_match_) {
            for (auto& p : row) p = kProbInit;
        }
        for (auto& row : is_rep0_long_) {
            for (auto& p : row) p = kProbInit;
        }
        for (auto& p : is_rep_) p = kProbInit;
        for (auto& p : is_rep_g0_) p = kProbInit;
        for (auto& p : is_rep_g1_) p = kProbInit;
        for (auto& p : is_rep_g2_) p = kProbInit;
        for (auto& tree : pos_slot_) {
            for (auto& p : tree) p = kProbInit;
        }
        for (auto& p : pos_decoders_) p = kProbInit;
        for (auto& p : align_) p = kProbInit;
        len_.init();
        rep_len_.init();
    }

    bool run(const std::uint8_t* input, std::size_t input_size) {
        RangeDecoder rc(input, input_size);
        if (!rc.init()) {
            return false;
        }
        out_.clear();
        const int pb_mask = (1 << props_.pb) - 1;
        const int lp_mask = (1 << props_.lp) - 1;
        const std::size_t lit_contexts = static_cast<std::size_t>(1) << (props_.lc + props_.lp);
        (void)lit_contexts;
        unsigned state = 0;
        std::uint32_t rep0 = 1;
        std::uint32_t rep1 = 1;
        std::uint32_t rep2 = 1;
        std::uint32_t rep3 = 1;
        std::uint8_t prev_byte = 0;

        for (;;) {
            if (!rc.ok()) {
                return false;
            }
            if (out_.size() > max_output_) {
                return false;
            }
            const std::uint32_t pos = static_cast<std::uint32_t>(out_.size());
            const int pos_state = static_cast<int>(pos & static_cast<std::uint32_t>(pb_mask));
            if (state >= kNumStates + 4) {
                return false;
            }
            if (rc.decodeBit(is_match_[state][pos_state]) == 0) {
                // Литерал.
                const std::size_t lit_state =
                    (static_cast<std::size_t>(pos & static_cast<std::uint32_t>(lp_mask)) << props_.lc) +
                    static_cast<std::size_t>(prev_byte >> (8 - props_.lc));
                std::uint16_t* probs = literal_.data() + lit_state * 0x300;
                std::uint32_t symbol = 1;
                if (state < 7) {
                    state = state < 4 ? 0 : state - 3;
                    while (symbol < 0x100) {
                        symbol = (symbol << 1) | rc.decodeBit(probs[symbol]);
                    }
                } else {
                    if (rep0 == 0 || rep0 > out_.size()) {
                        return false;
                    }
                    std::uint32_t match_byte = out_[out_.size() - rep0];
                    std::uint32_t offs = 0x100;
                    state -= (state < 10) ? 3 : 6;
                    while (symbol < 0x100) {
                        match_byte <<= 1;
                        const std::uint32_t bit = offs;
                        offs &= match_byte;
                        const std::uint32_t decoded = rc.decodeBit(probs[offs + bit + symbol]);
                        symbol = (symbol << 1) | decoded;
                        if (decoded == 0) {
                            offs ^= bit;
                        }
                    }
                }
                if (!rc.ok()) {
                    return false;
                }
                prev_byte = static_cast<std::uint8_t>(symbol & 0xFF);
                out_.push_back(prev_byte);
                continue;
            }

            // Совпадение / повтор.
            if (rc.decodeBit(is_rep_[state]) == 0) {
                // Обычное совпадение (новая дистанция).
                state += kNumStates;
                const std::uint32_t len_symbol = len_.decode(rc, pos_state);
                if (!rc.ok()) {
                    return false;
                }
                const std::uint32_t len_state = std::min<std::uint32_t>(len_symbol, kNumLenToPosStates - 1);
                const std::uint32_t pos_slot = decodeBitTree(rc, pos_slot_[len_state], 6);
                std::uint32_t distance = pos_slot;
                if (pos_slot >= static_cast<std::uint32_t>(kStartPosModelIndex)) {
                    const std::uint32_t num_direct_bits = (pos_slot >> 1) - 1;
                    distance = (2u | (pos_slot & 1u));
                    if (pos_slot < static_cast<std::uint32_t>(kEndPosModelIndex)) {
                        distance <<= num_direct_bits;
                        distance++;
                        std::uint32_t m = 1;
                        int bits_left = static_cast<int>(num_direct_bits);
                        while (bits_left-- > 0) {
                            if (distance >= kNumFullDistances) {
                                return false;
                            }
                            std::uint16_t& p = pos_decoders_[distance];
                            if (rc.decodeBit(p) == 0) {
                                distance += m;
                                m += m;
                            } else {
                                m += m;
                                distance += m;
                            }
                        }
                        distance -= m;
                    } else {
                        int direct = static_cast<int>(num_direct_bits - kNumAlignBits);
                        std::uint32_t d = distance;
                        while (direct-- > 0) {
                            d = (d << 1) | rc.decodeDirectBits(1);
                        }
                        d = (d << kNumAlignBits) | decodeReverseBitTree(rc, align_, kNumAlignBits);
                        distance = d;
                    }
                }
                if (!rc.ok()) {
                    return false;
                }
                if (distance == 0xFFFFFFFFu) {
                    // End-of-stream marker.
                    return true;
                }
                rep3 = rep2;
                rep2 = rep1;
                rep1 = rep0;
                rep0 = distance + 1;
                state = (state < kNumStates + 7) ? 7 : 10;
                if (rep0 == 0 || rep0 > out_.size()) {
                    return false;
                }
                if (!copyMatch(rep0, len_symbol + kMatchMinLen)) {
                    return false;
                }
                prev_byte = out_.back();
            } else {
                // Повтор (rep match) или короткий повтор.
                if (rc.decodeBit(is_rep_g0_[state]) == 0) {
                    if (rc.decodeBit(is_rep0_long_[state][pos_state]) == 0) {
                        state = state < 7 ? 9 : 11;
                        if (rep0 == 0 || rep0 > out_.size()) {
                            return false;
                        }
                        prev_byte = out_[out_.size() - rep0];
                        out_.push_back(prev_byte);
                        continue;
                    }
                } else {
                    std::uint32_t distance = 0;
                    if (rc.decodeBit(is_rep_g1_[state]) == 0) {
                        distance = rep1;
                    } else {
                        if (rc.decodeBit(is_rep_g2_[state]) == 0) {
                            distance = rep2;
                        } else {
                            distance = rep3;
                            rep3 = rep2;
                        }
                        rep2 = rep1;
                    }
                    rep1 = rep0;
                    rep0 = distance;
                }
                state = state < 7 ? 8 : 11;
                const std::uint32_t len_symbol = rep_len_.decode(rc, pos_state);
                if (!rc.ok()) {
                    return false;
                }
                if (rep0 == 0 || rep0 > out_.size()) {
                    return false;
                }
                if (!copyMatch(rep0, len_symbol + kMatchMinLen)) {
                    return false;
                }
                prev_byte = out_.back();
            }
        }
    }

private:
    bool copyMatch(std::uint32_t distance, std::uint32_t length) {
        if (out_.size() + length > max_output_) {
            return false;
        }
        for (std::uint32_t i = 0; i < length; ++i) {
            const std::uint8_t byte = out_[out_.size() - distance];
            out_.push_back(byte);
        }
        return true;
    }

    const LzmaProps& props_;
    std::vector<std::uint8_t>& out_;
    std::size_t max_output_;

    std::vector<std::uint16_t> literal_;
    std::uint16_t is_match_[16][kNumPosStatesMax];
    std::uint16_t is_rep_[16];
    std::uint16_t is_rep_g0_[16];
    std::uint16_t is_rep_g1_[16];
    std::uint16_t is_rep_g2_[16];
    std::uint16_t is_rep0_long_[16][kNumPosStatesMax];
    std::uint16_t pos_slot_[kNumLenToPosStates][64];
    std::uint16_t pos_decoders_[kNumFullDistances];
    std::uint16_t align_[16];
    LenCoder len_;
    LenCoder rep_len_;
};

}  // namespace

bool lzma1_decompress_raw(const std::uint8_t* input, std::size_t input_size, const LzmaProps& props,
                          std::vector<std::uint8_t>& out, std::size_t max_output) {
    if (input == nullptr || input_size < 5) {
        return false;
    }
    if (props.lc < 0 || props.lc > 8 || props.lp < 0 || props.lp > 4 || props.pb < 0 || props.pb > 4) {
        return false;
    }
    LzmaDecoder decoder(props, out, max_output);
    return decoder.run(input, input_size);
}

}  // namespace mcvmp
