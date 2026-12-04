// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#include <crypto/ed25519_verify.h>
#include <crypto/sha512.h>
#include <boost/multiprecision/cpp_int.hpp>
#include <optional>

namespace {
using boost::multiprecision::cpp_int;
const cpp_int& P() { static const cpp_int p = (cpp_int{1} << 255) - 19; return p; }
const cpp_int& L() {
    static const cpp_int l = (cpp_int{1} << 252) + cpp_int{"27742317777372353535851937790883648493"};
    return l;
}
cpp_int Mod(cpp_int x) {
    x %= P();
    if (x < 0) x += P();
    return x;
}
cpp_int Pow(const cpp_int& x, const cpp_int& exponent) {
    return boost::multiprecision::powm(x, exponent, P());
}
const cpp_int& D() {
    static const cpp_int d = Mod(-121665 * Pow(cpp_int{121666}, P()-2));
    return d;
}
const cpp_int& SqrtM1() {
    static const cpp_int i = Pow(cpp_int{2}, (P()-1)/4);
    return i;
}
cpp_int Little(std::span<const uint8_t> bytes) {
    cpp_int n = 0;
    for (size_t i = bytes.size(); i > 0; --i) {
        n <<= 8;
        n += bytes[i-1];
    }
    return n;
}
struct Point { cpp_int x, y, z, t; };
Point Identity() { return {0, 1, 1, 0}; }
bool Equal(const Point& a, const Point& b) {
    return Mod(a.x*b.z-b.x*a.z) == 0 && Mod(a.y*b.z-b.y*a.z) == 0;
}
// Complete extended-coordinate addition for a=-1 twisted Edwards curves.
// Every operand is public, and the implementation is intentionally not
// suitable for secret scalars. Intermediate values are reduced modulo p.
Point Add(const Point& p, const Point& q) {
    const cpp_int a = Mod((p.y-p.x)*(q.y-q.x));
    const cpp_int b = Mod((p.y+p.x)*(q.y+q.x));
    const cpp_int c = Mod(2*D()*p.t*q.t);
    const cpp_int d = Mod(2*p.z*q.z);
    const cpp_int e = Mod(b-a), f = Mod(d-c), g = Mod(d+c), h = Mod(b+a);
    return {Mod(e*f), Mod(g*h), Mod(f*g), Mod(e*h)};
}
Point Mul(Point p, cpp_int n) {
    Point result = Identity();
    while (n > 0) {
        if ((n & 1) != 0) result = Add(result,p);
        p = Add(p,p);
        n >>= 1;
    }
    return result;
}
std::optional<Point> Decode(std::array<uint8_t,32> bytes) {
    const bool sign = (bytes[31] & 0x80) != 0;
    bytes[31] &= 0x7f;
    const cpp_int y = Little(bytes);
    if (y >= P()) return std::nullopt;
    const cpp_int yy = Mod(y*y);
    const cpp_int u = Mod(yy-1), v = Mod(D()*yy+1);
    if (v == 0) return std::nullopt;
    const cpp_int xx = Mod(u*Pow(v,P()-2));
    cpp_int x = Pow(xx,(P()+3)/8);
    if (Mod(x*x) != xx) x = Mod(x*SqrtM1());
    if (Mod(x*x) != xx || (x == 0 && sign)) return std::nullopt;
    if (((x & 1) != 0) != sign) x = Mod(-x);
    return Point{x,y,1,Mod(x*y)};
}
bool PrimeOrder(const Point& p) {
    return !Equal(p,Identity()) && Equal(Mul(p,L()),Identity());
}
const Point& Base() {
    static const Point base = [] {
        std::array<uint8_t,32> b{};
        b.fill(0x66);
        b[0] = 0x58;
        return Decode(b).value();
    }();
    return base;
}
}

bool VerifyEd25519Strict(const std::array<uint8_t,32>& key,
    std::span<const uint8_t> message, const std::array<uint8_t,64>& signature)
{
    std::array<uint8_t,32> encoded_r{};
    for (size_t i = 0; i < encoded_r.size(); ++i) encoded_r[i] = signature[i];
    const cpp_int s = Little(std::span<const uint8_t>{signature}.subspan(32));
    if (s >= L()) return false;
    const auto a = Decode(key), r = Decode(encoded_r);
    if (!a || !r || !PrimeOrder(*a) || !PrimeOrder(*r)) return false;
    std::array<uint8_t,64> digest{};
    CSHA512 hash;
    hash.Write(encoded_r.data(),encoded_r.size()).Write(key.data(),key.size());
    if (!message.empty()) hash.Write(message.data(),message.size());
    hash.Finalize(digest.data());
    const cpp_int k = Little(digest) % L();
    return Equal(Mul(Base(),s),Add(*r,Mul(*a,k)));
}
