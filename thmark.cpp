#include <algorithm>
#include <array>
#include <cstdint>
#include <cmath>
#include <cctype>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <stdexcept>
#include <system_error>
#include <vector>

namespace fs = std::filesystem;

namespace {
constexpr std::array<uint64_t, 80> K = {
    0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
    0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
    0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
    0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL
};

constexpr std::array<uint64_t, 8> INITIAL = {
    0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,
    0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,
    0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL
};

uint64_t rotr(uint64_t x, unsigned n) { return (x >> n) | (x << (64U - n)); }

class Sha512 {
public:
    Sha512() : state_(INITIAL) {}

    void update(const uint8_t* data, size_t length) {
        total_bytes_ += static_cast<uint64_t>(length);
        while (length > 0) {
            const size_t take = std::min(length, buffer_.size() - used_);
            std::copy(data, data + take, buffer_.begin() + static_cast<std::ptrdiff_t>(used_));
            used_ += take;
            data += take;
            length -= take;
            if (used_ == buffer_.size()) {
                transform(buffer_.data());
                used_ = 0;
            }
        }
    }

    void update(const std::string& text) {
        update(reinterpret_cast<const uint8_t*>(text.data()), text.size());
    }

    std::array<uint8_t, 64> finish() {
        const uint64_t bit_low = total_bytes_ << 3U;
        const uint64_t bit_high = total_bytes_ >> 61U;
        buffer_[used_++] = 0x80;
        if (used_ > 112) {
            std::fill(buffer_.begin() + static_cast<std::ptrdiff_t>(used_), buffer_.end(), 0);
            transform(buffer_.data());
            used_ = 0;
        }
        std::fill(buffer_.begin() + static_cast<std::ptrdiff_t>(used_), buffer_.begin() + 112, 0);
        for (int i = 0; i < 8; ++i) buffer_[119 - i] = static_cast<uint8_t>(bit_high >> (i * 8));
        for (int i = 0; i < 8; ++i) buffer_[127 - i] = static_cast<uint8_t>(bit_low >> (i * 8));
        transform(buffer_.data());

        std::array<uint8_t, 64> out{};
        for (size_t i = 0; i < state_.size(); ++i)
            for (int j = 0; j < 8; ++j)
                out[i * 8 + static_cast<size_t>(j)] = static_cast<uint8_t>(state_[i] >> (56 - j * 8));
        return out;
    }

private:
    void transform(const uint8_t* block) {
        std::array<uint64_t, 80> w{};
        for (size_t i = 0; i < 16; ++i) {
            uint64_t v = 0;
            for (size_t j = 0; j < 8; ++j) v = (v << 8U) | block[i * 8 + j];
            w[i] = v;
        }
        for (size_t i = 16; i < 80; ++i) {
            const uint64_t s0 = rotr(w[i - 15], 1) ^ rotr(w[i - 15], 8) ^ (w[i - 15] >> 7U);
            const uint64_t s1 = rotr(w[i - 2], 19) ^ rotr(w[i - 2], 61) ^ (w[i - 2] >> 6U);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint64_t a=state_[0], b=state_[1], c=state_[2], d=state_[3];
        uint64_t e=state_[4], f=state_[5], g=state_[6], h=state_[7];
        for (size_t i = 0; i < 80; ++i) {
            const uint64_t s1 = rotr(e,14) ^ rotr(e,18) ^ rotr(e,41);
            const uint64_t ch = (e & f) ^ (~e & g);
            const uint64_t t1 = h + s1 + ch + K[i] + w[i];
            const uint64_t s0 = rotr(a,28) ^ rotr(a,34) ^ rotr(a,39);
            const uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint64_t t2 = s0 + maj;
            h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        state_[0]+=a; state_[1]+=b; state_[2]+=c; state_[3]+=d;
        state_[4]+=e; state_[5]+=f; state_[6]+=g; state_[7]+=h;
    }

    std::array<uint64_t, 8> state_;
    std::array<uint8_t, 128> buffer_{};
    size_t used_ = 0;
    uint64_t total_bytes_ = 0;
};

std::array<uint8_t, 64> sha512(const std::vector<uint8_t>& bytes) {
    Sha512 hash;
    if (!bytes.empty()) hash.update(bytes.data(), bytes.size());
    return hash.finish();
}

std::array<uint8_t, 64> hash_file(const fs::path& path, bool show_progress = true) {
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::runtime_error("cannot open input file");
    std::error_code size_error;
    const uintmax_t file_size = fs::file_size(path, size_error);
    const bool know_size = !size_error;
    uintmax_t processed = 0;
    Sha512 hash;
    std::array<uint8_t, 1024 * 1024> chunk{};
    while (input) {
        input.read(reinterpret_cast<char*>(chunk.data()), static_cast<std::streamsize>(chunk.size()));
        const auto got = input.gcount();
        if (got > 0) {
            hash.update(chunk.data(), static_cast<size_t>(got));
            processed += static_cast<uintmax_t>(got);
            unsigned percent = 0;
            if (know_size && file_size > 0)
                percent = static_cast<unsigned>(std::min<long double>(100.0L, (static_cast<long double>(processed) * 100.0L) / static_cast<long double>(file_size)));
            else if (know_size)
                percent = 100;
            if (show_progress)
                std::cerr << "\r[━━━━━─────────────] " << std::setw(3) << percent << "%  hashing file" << std::flush;
        }
    }
    if (!input.eof()) throw std::runtime_error("error while reading input file");
    if (show_progress) {
        if (know_size && file_size == 0)
            std::cerr << "\r[━━━━━─────────────] 100%  hashing file" << std::flush;
        std::cerr << '\n';
    }
    return hash.finish();
}

std::array<uint64_t, 18> make_slots(const std::array<uint8_t, 64>& digest) {
    std::array<uint64_t, 18> slots{};
    const std::string domain = "THMARK-SLOT-V1";
    for (uint64_t i = 0; i < slots.size(); ++i) {
        std::vector<uint8_t> material(domain.begin(), domain.end());
        material.insert(material.end(), digest.begin(), digest.end());
        for (int shift = 56; shift >= 0; shift -= 8)
            material.push_back(static_cast<uint8_t>(i >> shift));
        const auto block = sha512(material);
        uint64_t value = 0;
        for (size_t j = 0; j < 8; ++j) value = (value << 8U) | block[j];
        slots[static_cast<size_t>(i)] = value % 1000000000ULL;
    }
    return slots;
}

// Tiny self-contained RGBA rasterizer and PNG encoder. No SVG, zlib, or image library.
struct Color { int r, g, b, a; };

Color mix(Color a, Color b, double t) {
    t = std::clamp(t, 0.0, 1.0);
    return {
        static_cast<int>(std::lround(a.r + (b.r - a.r) * t)),
        static_cast<int>(std::lround(a.g + (b.g - a.g) * t)),
        static_cast<int>(std::lround(a.b + (b.b - a.b) * t)),
        static_cast<int>(std::lround(a.a + (b.a - a.a) * t))
    };
}

class Image {
public:
    static constexpr int W = 256;
    static constexpr int H = 256;
    std::vector<uint8_t> pixels = std::vector<uint8_t>(W * H * 4, 0);

    void pixel(int x, int y, Color c) {
        if (x < 0 || y < 0 || x >= W || y >= H || c.a <= 0) return;
        const size_t at = (static_cast<size_t>(y) * W + static_cast<size_t>(x)) * 4;
        const int oldA = pixels[at + 3];
        const int outA = c.a + (oldA * (255 - c.a) + 127) / 255;
        if (outA == 0) return;
        for (size_t k = 0; k < 3; ++k) {
            const int src = k == 0 ? c.r : (k == 1 ? c.g : c.b);
            pixels[at + k] = static_cast<uint8_t>((src * c.a + pixels[at + k] * oldA * (255 - c.a) / 255 + outA / 2) / outA);
        }
        pixels[at + 3] = static_cast<uint8_t>(outA);
    }

    void roundedRect(double x0, double y0, double x1, double y1, double radius,
                     Color top, Color bottom, Color border = {0,0,0,0}, int borderWidth = 0) {
        const int left = std::max(0, static_cast<int>(std::floor(x0 - 1)));
        const int right = std::min(W - 1, static_cast<int>(std::ceil(x1 + 1)));
        const int topY = std::max(0, static_cast<int>(std::floor(y0 - 1)));
        const int bottomY = std::min(H - 1, static_cast<int>(std::ceil(y1 + 1)));
        const double cr = std::max(0.0, radius);
        for (int y = topY; y <= bottomY; ++y) {
            for (int x = left; x <= right; ++x) {
                const double px = x + 0.5, py = y + 0.5;
                const double qx = std::max(std::max(x0 + cr - px, 0.0), px - (x1 - cr));
                const double qy = std::max(std::max(y0 + cr - py, 0.0), py - (y1 - cr));
                const double outside = std::sqrt(qx*qx + qy*qy) - cr;
                if (outside > 0.65 || px < x0 || px > x1 || py < y0 || py > y1) continue;
                const double t = (py - y0) / std::max(1.0, y1 - y0);
                if (borderWidth > 0 && outside > -borderWidth)
                    pixel(x, y, border);
                else
                    pixel(x, y, mix(top, bottom, t));
            }
        }
    }

    void circle(double cx, double cy, double radius, Color color) {
        const int r = static_cast<int>(std::ceil(radius + 1));
        for (int y = static_cast<int>(cy) - r; y <= static_cast<int>(cy) + r; ++y)
            for (int x = static_cast<int>(cx) - r; x <= static_cast<int>(cx) + r; ++x) {
                const double d = std::hypot(x + 0.5 - cx, y + 0.5 - cy);
                if (d <= radius + 0.35) pixel(x, y, color);
            }
    }

    void ring(double cx, double cy, double radius, double thickness, Color color) {
        const int r = static_cast<int>(std::ceil(radius + thickness + 1));
        for (int y = static_cast<int>(cy) - r; y <= static_cast<int>(cy) + r; ++y)
            for (int x = static_cast<int>(cx) - r; x <= static_cast<int>(cx) + r; ++x) {
                const double d = std::hypot(x + 0.5 - cx, y + 0.5 - cy);
                if (std::abs(d - radius) <= thickness * 0.5 + 0.35) pixel(x, y, color);
            }
    }

    void line(double x0, double y0, double x1, double y1, double width, Color color) {
        const double dx = x1 - x0, dy = y1 - y0;
        const double len2 = dx*dx + dy*dy;
        const int pad = static_cast<int>(std::ceil(width + 1));
        const int minX = std::max(0, static_cast<int>(std::floor(std::min(x0,x1))) - pad);
        const int maxX = std::min(W-1, static_cast<int>(std::ceil(std::max(x0,x1))) + pad);
        const int minY = std::max(0, static_cast<int>(std::floor(std::min(y0,y1))) - pad);
        const int maxY = std::min(H-1, static_cast<int>(std::ceil(std::max(y0,y1))) + pad);
        for (int y = minY; y <= maxY; ++y)
            for (int x = minX; x <= maxX; ++x) {
                const double px = x + 0.5 - x0, py = y + 0.5 - y0;
                const double t = len2 == 0 ? 0 : std::clamp((px*dx + py*dy) / len2, 0.0, 1.0);
                const double d = std::hypot(px - t*dx, py - t*dy);
                if (d <= width * 0.5 + 0.35) pixel(x, y, color);
            }
    }

    void triangle(double ax, double ay, double bx, double by, double cx, double cy, Color color) {
        const double area = (bx-ax)*(cy-ay) - (by-ay)*(cx-ax);
        if (std::abs(area) < 0.001) return;
        const int minX = std::max(0, static_cast<int>(std::floor(std::min({ax,bx,cx}))));
        const int maxX = std::min(W-1, static_cast<int>(std::ceil(std::max({ax,bx,cx}))));
        const int minY = std::max(0, static_cast<int>(std::floor(std::min({ay,by,cy}))));
        const int maxY = std::min(H-1, static_cast<int>(std::ceil(std::max({ay,by,cy}))));
        for (int y = minY; y <= maxY; ++y)
            for (int x = minX; x <= maxX; ++x) {
                const double px=x+0.5, py=y+0.5;
                const double e1=(bx-ax)*(py-ay)-(by-ay)*(px-ax);
                const double e2=(cx-bx)*(py-by)-(cy-by)*(px-bx);
                const double e3=(ax-cx)*(py-cy)-(ay-cy)*(px-cx);
                if ((area > 0 && e1 >= -0.1 && e2 >= -0.1 && e3 >= -0.1) ||
                    (area < 0 && e1 <= 0.1 && e2 <= 0.1 && e3 <= 0.1)) pixel(x,y,color);
            }
    }
};

std::array<unsigned, 3> hsl_to_rgb(double h, double s, double l) {
    h = std::fmod(h, 360.0) / 360.0;
    const double c = (1.0 - std::abs(2.0 * l - 1.0)) * s;
    const double x = c * (1.0 - std::abs(std::fmod(h * 6.0, 2.0) - 1.0));
    const double m = l - c / 2.0;
    double r=0,g=0,b=0;
    if (h < 1.0/6.0) { r=c; g=x; }
    else if (h < 2.0/6.0) { r=x; g=c; }
    else if (h < 3.0/6.0) { g=c; b=x; }
    else if (h < 4.0/6.0) { g=x; b=c; }
    else if (h < 5.0/6.0) { r=x; b=c; }
    else { r=c; b=x; }
    return {static_cast<unsigned>(std::lround((r+m)*255)),
            static_cast<unsigned>(std::lround((g+m)*255)),
            static_cast<unsigned>(std::lround((b+m)*255))};
}

Color palette(double hue, double sat, double light, int alpha=255) {
    const auto rgb = hsl_to_rgb(hue, sat, light);
    return {static_cast<int>(rgb[0]),static_cast<int>(rgb[1]),static_cast<int>(rgb[2]),alpha};
}

uint32_t crc32(const uint8_t* data, size_t length) {
    uint32_t crc = 0xffffffffU;
    for (size_t i=0; i<length; ++i) {
        crc ^= data[i];
        for (int bit=0; bit<8; ++bit) crc = (crc >> 1U) ^ (0xedb88320U & (0U - (crc & 1U)));
    }
    return ~crc;
}

uint32_t adler32(const uint8_t* data, size_t length) {
    uint32_t a=1, b=0;
    for (size_t i=0; i<length; ++i) { a=(a+data[i])%65521U; b=(b+a)%65521U; }
    return (b << 16U) | a;
}

void append_be32(std::vector<uint8_t>& out, uint32_t value) {
    out.push_back(static_cast<uint8_t>(value >> 24U));
    out.push_back(static_cast<uint8_t>(value >> 16U));
    out.push_back(static_cast<uint8_t>(value >> 8U));
    out.push_back(static_cast<uint8_t>(value));
}

void png_chunk(std::vector<uint8_t>& png, const char type[4], const std::vector<uint8_t>& data) {
    append_be32(png, static_cast<uint32_t>(data.size()));
    const size_t start = png.size();
    for (int i=0; i<4; ++i) png.push_back(static_cast<uint8_t>(type[i]));
    png.insert(png.end(), data.begin(), data.end());
    append_be32(png, crc32(png.data()+start, png.size()-start));
}

void write_png(const fs::path& output, const Image& image, const std::string& threescore) {
    std::vector<uint8_t> raw;
    raw.reserve(Image::H * (1 + Image::W * 4));
    for (int y=0; y<Image::H; ++y) {
        raw.push_back(0); // PNG filter: None
        const size_t start = static_cast<size_t>(y) * Image::W * 4;
        raw.insert(raw.end(), image.pixels.begin()+static_cast<std::ptrdiff_t>(start),
                   image.pixels.begin()+static_cast<std::ptrdiff_t>(start + Image::W*4));
    }

    // A valid zlib stream containing uncompressed DEFLATE blocks. This keeps
    // PNG creation dependency-free while still writing a genuine PNG file.
    std::vector<uint8_t> compressed{0x78, 0x01};
    compressed.reserve(raw.size()+raw.size()/65535U*5U+16U);
    size_t offset=0;
    while (offset < raw.size()) {
        const uint16_t count=static_cast<uint16_t>(std::min<size_t>(65535,raw.size()-offset));
        const bool final=(offset+count==raw.size());
        compressed.push_back(final ? 0x01 : 0x00);
        compressed.push_back(static_cast<uint8_t>(count));
        compressed.push_back(static_cast<uint8_t>(count >> 8U));
        const uint16_t inverse=static_cast<uint16_t>(~count);
        compressed.push_back(static_cast<uint8_t>(inverse));
        compressed.push_back(static_cast<uint8_t>(inverse >> 8U));
        compressed.insert(compressed.end(),raw.begin()+static_cast<std::ptrdiff_t>(offset),
                          raw.begin()+static_cast<std::ptrdiff_t>(offset+count));
        offset+=count;
    }
    append_be32(compressed,adler32(raw.data(),raw.size()));

    std::vector<uint8_t> png{137,80,78,71,13,10,26,10};
    std::vector<uint8_t> ihdr;
    append_be32(ihdr,Image::W); append_be32(ihdr,Image::H);
    ihdr.insert(ihdr.end(),{8,6,0,0,0}); // 8-bit RGBA
    png_chunk(png,"IHDR",ihdr);
    png_chunk(png,"IDAT",compressed);
    std::vector<uint8_t> text;
    const std::string keyword = "THREESCORE";
    text.insert(text.end(), keyword.begin(), keyword.end());
    text.push_back(0);
    text.insert(text.end(), threescore.begin(), threescore.end());
    png_chunk(png,"tEXt",text);
    png_chunk(png,"IEND",{});

    std::ofstream file(output,std::ios::binary);
    if (!file) throw std::runtime_error("cannot create PNG output");
    file.write(reinterpret_cast<const char*>(png.data()),static_cast<std::streamsize>(png.size()));
    if (!file) throw std::runtime_error("error writing PNG output");
}

std::array<uint8_t, 5> tiny_glyph(char c) {
    // 3x5 uppercase bitmap font, designed to remain readable on a 256px stamp.
    switch (c) {
        case 'A': return {2,5,7,5,5}; case 'B': return {6,5,6,5,6};
        case 'C': return {3,4,4,4,3}; case 'D': return {6,5,5,5,6};
        case 'E': return {7,4,6,4,7}; case 'F': return {7,4,6,4,4};
        case 'G': return {3,4,5,5,3}; case 'H': return {5,5,7,5,5};
        case 'I': return {7,2,2,2,7}; case 'J': return {1,1,1,5,2};
        case 'K': return {5,5,6,5,5}; case 'L': return {4,4,4,4,7};
        case 'M': return {5,7,7,5,5}; case 'N': return {5,7,7,7,5};
        case 'O': return {2,5,5,5,2}; case 'P': return {6,5,6,4,4};
        case 'Q': return {2,5,5,7,3}; case 'R': return {6,5,6,5,5};
        case 'S': return {3,4,2,1,6}; case 'T': return {7,2,2,2,2};
        case 'U': return {5,5,5,5,7}; case 'V': return {5,5,5,5,2};
        case 'W': return {5,5,7,7,5}; case 'X': return {5,5,2,5,5};
        case 'Y': return {5,5,2,2,2}; case 'Z': return {7,1,2,4,7};
        case '0': return {7,5,5,5,7}; case '1': return {2,6,2,2,7};
        case '2': return {6,1,2,4,7}; case '3': return {6,1,2,1,6};
        case '4': return {5,5,7,1,1}; case '5': return {7,4,6,1,6};
        case '6': return {3,4,7,5,7}; case '7': return {7,1,2,2,2};
        case '8': return {7,5,7,5,7}; case '9': return {7,5,7,1,6};
        case '.': return {0,0,0,0,2}; case '-': return {0,0,7,0,0};
        case '_': return {0,0,0,0,7}; case '+': return {0,2,7,2,0};
        case '(': return {1,2,2,2,1}; case ')': return {4,2,2,2,4};
        case '[': return {3,2,2,2,3}; case ']': return {6,2,2,2,6};
        case ' ': return {0,0,0,0,0}; case '@': return {7,5,7,4,3};
        default: return {7,5,2,0,2};
    }
}

std::string display_filename(std::string filename) {
    std::string clean;
    clean.reserve(filename.size());
    for (unsigned char ch : filename) {
        if (ch >= 32 && ch <= 126) clean.push_back(static_cast<char>(std::toupper(ch)));
        else if ((ch & 0xC0U) != 0x80U) clean.push_back('?');
    }
    constexpr size_t maxChars=22;
    if (clean.size() > maxChars) {
        const size_t keepLeft=15, keepRight=maxChars-keepLeft-3;
        clean=clean.substr(0,keepLeft)+"..."+clean.substr(clean.size()-keepRight);
    }
    return clean.empty() ? "UNTITLED" : clean;
}

void draw_label(Image& image, const std::string& filename, double hue) {
    const Color panelTop{7,13,23,245}, panelBottom{17,28,42,245};
    const Color gold=palette(hue+42,0.75,0.72,235);
    image.roundedRect(38,202,218,228,6,panelTop,panelBottom,gold,1);
    const std::string label=display_filename(filename);
    constexpr int scale=2, advance=8;
    const int width=static_cast<int>(label.size())*advance-2;
    int x=(Image::W-width)/2;
    const int y=211;
    for (char ch : label) {
        const auto rows=tiny_glyph(ch);
        for (int row=0; row<5; ++row)
            for (int col=0; col<3; ++col)
                if ((rows[static_cast<size_t>(row)] & (1U << (2-col))) != 0)
                    for (int sy=0; sy<scale; ++sy)
                        for (int sx=0; sx<scale; ++sx)
                            image.pixel(x+col*scale+sx,y+row*scale+sy,{238,246,255,245});
        x+=advance;
    }
}

Image make_artwork(const std::array<uint64_t,18>& slots, const std::string& filename) {
    constexpr double PI=3.14159265358979323846;
    Image image;
    const uint64_t seed=slots[0] ^ (slots[5]<<1U) ^ (slots[11]<<7U) ^ slots[17];
    const double hue=static_cast<double>(seed%360ULL);
    const Color neon=palette(hue,0.82,0.66);
    const Color electric=palette(hue+68.0+static_cast<double>(slots[7]%48ULL),0.90,0.69);
    const Color hot=palette(hue+164.0+static_cast<double>(slots[13]%36ULL),0.88,0.68);
    const Color gold{236,184,91,255}, paleGold{255,224,155,255};

    // The silhouette is a hybrid microchip / premium casino token.
    image.roundedRect(23,15,233,241,34,{74,82,98,255},{12,18,29,255}, {8,11,18,255},5);
    image.roundedRect(17,9,239,247,34,{227,183,105,255},{91,56,32,255}, {255,222,151,255},2);
    image.roundedRect(25,17,231,239,29,{42,54,69,255},{8,14,24,255}, {255,220,145,210},2);
    image.roundedRect(34,26,222,230,23,{30,46,64,255},{5,12,22,255}, {101,139,164,220},2);
    image.roundedRect(39,31,217,225,19,{21,35,53,255},{5,11,21,255}, {neon.r,neon.g,neon.b,180},1);

    // Eighteen contacts: six on top, six on bottom, three on each side.
    // One contact per THMARK slot, with the slot controlling its finish.
    for (size_t i=0;i<18;++i) {
        const uint64_t v=slots[i];
        double x=0,y=0,w=13,h=0;
        if (i<6) { x=51.0+i*30.8; y=2; w=13; h=26; }
        else if (i<12) { x=51.0+(i-6)*30.8; y=228; w=13; h=26; }
        else if (i<15) { x=2; y=71.0+(i-12)*57.0; w=26; h=13; }
        else { x=228; y=71.0+(i-15)*57.0; w=26; h=13; }
        const Color pin=mix(gold,paleGold,static_cast<double>(v%100ULL)/160.0);
        image.roundedRect(x,y,x+w,y+h,3,{255,232,174,255},pin,{77,53,32,255},1);
        if (i<6 || (i>=12 && i<15)) image.line(x+2,y+3,x+w-2,y+3,1,{255,255,235,145});
        else image.line(x+3,y+2,x+3,y+h-2,1,{255,255,235,145});
    }

    // Etched traces route the contacts toward the central die.
    for (size_t i=0;i<18;++i) {
        const uint64_t v=slots[i];
        double sx=0,sy=0,ex=128,ey=115;
        if (i<6) { sx=57.5+i*30.8; sy=29; ex=79+i*19.6; ey=59+(v%9ULL); }
        else if (i<12) { sx=57.5+(i-6)*30.8; sy=227; ex=177-(i-6)*19.6; ey=173-(v%9ULL); }
        else if (i<15) { sx=29; sy=77.5+(i-12)*57; ex=69+(v%9ULL); ey=86+(i-12)*27; }
        else { sx=227; sy=77.5+(i-15)*57; ex=187-(v%9ULL); ey=86+(i-15)*27; }
        const double bendX=(sx+ex)*0.5 + static_cast<double>((v>>8U)%21ULL)-10.0;
        image.line(sx,sy,sx,bendX==0?sy:((sy+ey)*0.5),1.6,{gold.r,gold.g,gold.b,125});
        image.line(sx,(sy+ey)*0.5,bendX,(sy+ey)*0.5,1.6,{neon.r,neon.g,neon.b,150});
        image.line(bendX,(sy+ey)*0.5,ex,ey,1.6,{neon.r,neon.g,neon.b,135});
        image.circle(ex,ey,1.8,{paleGold.r,paleGold.g,paleGold.b,190});
    }

    // Die chamber and luminous inner rings.
    image.circle(128,116,70,{3,8,16,245});
    image.ring(128,116,67,2.0,{gold.r,gold.g,gold.b,210});
    image.ring(128,116,59,1.0,{neon.r,neon.g,neon.b,190});
    image.ring(128,116,47,1.0,{electric.r,electric.g,electric.b,150});

    // 18 hash-shaped crystal facets build the central chip's unique insignia.
    for (size_t i=0;i<18;++i) {
        const uint64_t v=slots[i];
        const double a=-PI/2.0+2.0*PI*static_cast<double>(i)/18.0;
        const double jitter=(static_cast<double>((v>>9U)%1001ULL)/1000.0-0.5)*0.20;
        const double aa=a+jitter;
        const double span=0.12+static_cast<double>((v/37ULL)%100ULL)/1000.0;
        const double r1=23.0+static_cast<double>(v%11ULL);
        const double r2=48.0+static_cast<double>((v>>16U)%17ULL);
        const double x1=128+r1*std::cos(aa-span), y1=116+r1*std::sin(aa-span);
        const double x2=128+r2*std::cos(aa), y2=116+r2*std::sin(aa);
        const double x3=128+r1*std::cos(aa+span), y3=116+r1*std::sin(aa+span);
        const Color facet=(i%3==0)?neon:((i%3==1)?electric:hot);
        image.triangle(128,116,x1,y1,x2,y2,{facet.r,facet.g,facet.b,static_cast<int>(155+(v%75ULL))});
        image.triangle(128,116,x2,y2,x3,y3,{facet.r,facet.g,facet.b,static_cast<int>(115+(v%85ULL))});
        image.line(128,116,x2,y2,0.8,{255,255,255,105});
    }

    // A machined, many-sided crystal in the center.
    for (size_t i=0;i<12;++i) {
        const uint64_t v=slots[(i*7U+4U)%slots.size()];
        const double a=-PI/2.0+2.0*PI*static_cast<double>(i)/12.0;
        const double r=13.0+static_cast<double>(v%12ULL);
        const double x=128+r*std::cos(a), y=116+r*std::sin(a);
        const double a2=a+2.0*PI/12.0;
        const double r2=13.0+static_cast<double>(slots[(i*7U+11U)%slots.size()]%12ULL);
        image.triangle(128,116,x,y,128+r2*std::cos(a2),116+r2*std::sin(a2),
                       (i%2)?Color{230,245,255,230}:Color{255,210,125,230});
    }
    image.circle(128,116,5.0,{255,255,244,255});
    image.circle(128,116,10.0,{255,255,255,35});

    // Corner screw heads, tiny status lamps, and micro-etching.
    for (int yy : {49,183}) for (int xx : {49,207}) {
        image.circle(xx,yy,4.2,{7,12,19,255});
        image.ring(xx,yy,3.2,1.0,gold);
        image.line(xx-1.6,yy,xx+1.6,yy,0.8,{255,232,178,220});
    }
    for (size_t i=0;i<8;++i) {
        const uint64_t v=slots[(i*5U+2U)%18U];
        const double x=64.0+i*18.2;
        image.circle(x,190,1.8,(v&1ULL)?neon:hot);
    }

    draw_label(image,filename,hue);
    return image;
}

std::string digest_hex(const std::array<uint8_t, 64>& digest) {
    static constexpr char HEX[] = "0123456789abcdef";
    std::string out;
    out.reserve(128);
    for (uint8_t byte : digest) {
        out.push_back(HEX[byte >> 4U]);
        out.push_back(HEX[byte & 0x0FU]);
    }
    return out;
}

std::string percent_encode(const std::string& value) {
    static constexpr char HEX[] = "0123456789ABCDEF";
    std::string out;
    for (unsigned char ch : value) {
        const bool safe = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                          (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-';
        if (safe) out.push_back(static_cast<char>(ch));
        else {
            out.push_back('%');
            out.push_back(HEX[ch >> 4U]);
            out.push_back(HEX[ch & 0x0FU]);
        }
    }
    return out;
}

int hex_value(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

std::string percent_decode(const std::string& value) {
    std::string out;
    for (size_t i = 0; i < value.size(); ++i) {
        if (value[i] != '%') {
            out.push_back(value[i]);
            continue;
        }
        if (i + 2 >= value.size()) throw std::runtime_error("invalid filename encoding in manifest");
        const int hi = hex_value(value[i + 1]);
        const int lo = hex_value(value[i + 2]);
        if (hi < 0 || lo < 0) throw std::runtime_error("invalid filename encoding in manifest");
        out.push_back(static_cast<char>((hi << 4) | lo));
        i += 2;
    }
    return out;
}

struct Manifest {
    std::string algorithm;
    std::string artifact_sha512;
    uintmax_t artifact_size = 0;
    std::string original_filename;
    std::string stamp_filename;
    std::string stamp_sha512;
};

std::string score_payload(const Manifest& m) {
    std::ostringstream out;
    out << "format=THREESCORE-1\n"
        << "algorithm=SHA-512\n"
        << "artifact_sha512=" << m.artifact_sha512 << '\n'
        << "artifact_size=" << m.artifact_size << '\n'
        << "original_filename=" << percent_encode(m.original_filename) << '\n'
        << "slots=18x9\n";
    return out.str();
}

std::string score_record(const Manifest& m) {
    const std::string payload = score_payload(m);
    std::vector<uint8_t> bytes(payload.begin(), payload.end());
    return payload + "record_sha512=" + digest_hex(sha512(bytes)) + "\n";
}

Manifest read_threescore(const fs::path& png_path) {
    std::ifstream in(png_path, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open THREESCORE PNG: " + png_path.string());
    std::vector<uint8_t> png((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    const uint8_t signature[8] = {137,80,78,71,13,10,26,10};
    if (png.size() < 8 || !std::equal(signature, signature + 8, png.begin()))
        throw std::runtime_error("invalid PNG signature");
    size_t pos = 8;
    std::string record;
    bool found = false;
    while (pos + 12 <= png.size()) {
        const uint32_t len = (static_cast<uint32_t>(png[pos]) << 24U) |
            (static_cast<uint32_t>(png[pos+1]) << 16U) | (static_cast<uint32_t>(png[pos+2]) << 8U) | png[pos+3];
        if (static_cast<uint64_t>(pos) + 12ULL + len > png.size()) throw std::runtime_error("truncated PNG chunk");
        const size_t type_pos = pos + 4;
        const size_t data_pos = pos + 8;
        const size_t crc_pos = data_pos + len;
        const uint32_t stored = (static_cast<uint32_t>(png[crc_pos]) << 24U) |
            (static_cast<uint32_t>(png[crc_pos+1]) << 16U) | (static_cast<uint32_t>(png[crc_pos+2]) << 8U) | png[crc_pos+3];
        if (crc32(png.data() + type_pos, 4U + len) != stored) throw std::runtime_error("PNG chunk CRC mismatch");
        const std::string type(reinterpret_cast<const char*>(png.data()+type_pos), 4);
        if (type == "tEXt" && len >= 11 && std::equal(png.begin()+static_cast<std::ptrdiff_t>(data_pos), png.begin()+static_cast<std::ptrdiff_t>(data_pos+10), "THREESCORE") && png[data_pos+10] == 0) {
            if (found) throw std::runtime_error("duplicate THREESCORE metadata");
            record.assign(reinterpret_cast<const char*>(png.data()+data_pos+11), len-11);
            found = true;
        }
        pos = crc_pos + 4;
        if (type == "IEND") break;
    }
    if (!found) throw std::runtime_error("PNG does not contain a THREESCORE record");
    const std::string key = "record_sha512=";
    const size_t at = record.rfind(key);
    if (at == std::string::npos) throw std::runtime_error("THREESCORE integrity field missing");
    const std::string payload = record.substr(0, at);
    std::string recorded = record.substr(at + key.size());
    if (!recorded.empty() && recorded.back() == '\n') recorded.pop_back();
    std::vector<uint8_t> bytes(payload.begin(), payload.end());
    if (recorded != digest_hex(sha512(bytes))) throw std::runtime_error("THREESCORE metadata integrity check failed");
    std::map<std::string,std::string> fields;
    std::istringstream lines(payload);
    std::string line;
    while (std::getline(lines,line)) {
        const size_t eq = line.find('=');
        if (eq != std::string::npos) fields.emplace(line.substr(0,eq),line.substr(eq+1));
    }
    if (fields["format"] != "THREESCORE-1" || fields["algorithm"] != "SHA-512" || fields["slots"] != "18x9")
        throw std::runtime_error("unsupported THREESCORE format");
    Manifest m;
    m.algorithm = fields["algorithm"];
    m.artifact_sha512 = fields["artifact_sha512"];
    m.original_filename = percent_decode(fields["original_filename"]);
    try { m.artifact_size = std::stoull(fields["artifact_size"]); }
    catch (...) { throw std::runtime_error("invalid THREESCORE artifact size"); }
    if (m.artifact_sha512.size() != 128 || !std::all_of(m.artifact_sha512.begin(),m.artifact_sha512.end(),[](char c){return std::isxdigit(static_cast<unsigned char>(c)) != 0;}))
        throw std::runtime_error("invalid THREESCORE artifact fingerprint");
    return m;
}

void require_regular_file(const fs::path& path, const std::string& label) {
    std::error_code ec;
    if (!fs::exists(path, ec) || ec || !fs::is_regular_file(path, ec) || ec)
        throw std::runtime_error(label + " must be an existing regular file: " + path.string());
}

int mark_one(const fs::path& input) {
    require_regular_file(input, "input");
    std::cout << "MARK: " << input.string() << '\n';
    const auto digest = hash_file(input);
    const auto slots = make_slots(digest);
    const std::string filename = input.filename().u8string();
    const Image artwork = make_artwork(slots, filename);

    const fs::path stamp_path(input.string() + ".threescore.png");
    Manifest manifest;
    manifest.algorithm = "SHA-512";
    manifest.artifact_sha512 = digest_hex(digest);
    manifest.artifact_size = fs::file_size(input);
    manifest.original_filename = filename;
    const std::string embedded = score_record(manifest);
    write_png(stamp_path, artwork, embedded);

    std::cout << "  THREESCORE: " << stamp_path.string() << '\n'
              << "  STATUS:     SEALED (self-contained PNG)\n";
    return 0;
}

int verify_one(const fs::path& input, const fs::path& stamp_path) {
    require_regular_file(input, "input");
    require_regular_file(stamp_path, "THREESCORE PNG");
    std::cout << "VERIFY: " << input.string() << '\n';
    const Manifest score = read_threescore(stamp_path);
    const auto digest = hash_file(input);
    const std::string actual_digest = digest_hex(digest);
    const uintmax_t actual_size = fs::file_size(input);
    const bool artifact_ok = actual_digest == score.artifact_sha512 && actual_size == score.artifact_size;
    if (artifact_ok) std::cout << "  ARTIFACT: VERIFIED\n";
    else {
        std::cout << "  ARTIFACT: MISMATCH\n";
        if (actual_size != score.artifact_size) std::cout << "  SIZE:     expected " << score.artifact_size << ", found " << actual_size << " bytes\n";
        else std::cout << "  CONTENT:  does not match embedded SHA-512 fingerprint\n";
    }
    if (input.filename().u8string() != score.original_filename)
        std::cout << "  NOTE:     renamed; original name was " << score.original_filename << '\n';
    if (artifact_ok) { std::cout << "  STATUS:   VERIFIED\n"; return 0; }
    std::cout << "  STATUS:   FAILED\n";
    return 1;
}

void print_help(const char* exe) {
    std::cout << "THMARK 1.3.0 - self-contained THREESCORE seals\n\n"
              << "Usage:\n"
              << "  " << exe << " mark <file> [file ...]\n"
              << "  " << exe << " verify <file> [threescore.png]\n"
              << "  " << exe << " <file>                 (same as mark)\n\n"
              << "MARK creates one self-contained seal beside each file:\n"
              << "  <file>.threescore.png  artwork + embedded verification record\n\n"
              << "VERIFY reads the record directly from the PNG. No manifest is needed.\n\n"
              << "The artwork is generated locally. The filename is only a visual\n"
              << "caption; file contents determine the fingerprint.\n"
              << "No external crypto, image, or compression libraries are required.\n\n"
              << "Exit codes: 0 = verified/success, 1 = mismatch or operation error,\n"
              << "            2 = command-line usage error.\n\n"
              << "Note: THREESCORE detects mismatches; it is not a publisher digital signature.\n";
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 2 && (std::string(argv[1]) == "--help" || std::string(argv[1]) == "-h")) {
        print_help(argv[0]);
        return 0;
    }
    if (argc == 2 && std::string(argv[1]) == "--version") {
        std::cout << "THMARK 1.3.0 (THREESCORE)\n";
        return 0;
    }
    if (argc < 2) {
        std::cerr << "Try --help for usage.\n";
        return 2;
    }

    const std::string command = argv[1];
    try {
        if (command == "verify") {
            if (argc < 3 || argc > 4) {
                std::cerr << "Usage: " << argv[0] << " verify <file> [threescore.png]\n";
                return 2;
            }
            const fs::path input = fs::u8path(argv[2]);
            const fs::path stamp = argc == 4 ? fs::u8path(argv[3]) : fs::path(input.string() + ".threescore.png");
            return verify_one(input, stamp);
        }

        int first_file = 1;
        if (command == "mark") first_file = 2;
        else if (command.rfind("-", 0) == 0) {
            std::cerr << "Unknown option: " << command << "\nTry --help for usage.\n";
            return 2;
        }
        if (first_file >= argc) {
            std::cerr << "Usage: " << argv[0] << " mark <file> [file ...]\n";
            return 2;
        }
        int failures = 0;
        for (int i = first_file; i < argc; ++i) {
            try {
                if (mark_one(fs::u8path(argv[i])) != 0) ++failures;
            } catch (const std::exception& e) {
                ++failures;
                std::cerr << "THMARK: " << e.what() << '\n';
            }
        }
        return failures == 0 ? 0 : 1;
    } catch (const std::exception& e) {
        std::cerr << "THMARK: " << e.what() << '\n';
        return 1;
    }
}
