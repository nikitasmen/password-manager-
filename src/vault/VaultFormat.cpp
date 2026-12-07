#include "VaultFormat.h"

#include <algorithm>
#include <cctype>
#include <chrono>

#include "../core/base64.h"

namespace {
const char* kKeyAad = "pwvault/v1/key";

CipherAlg algOf(const std::string& name) {
    auto alg = cipherFromName(name);
    if (!alg) throw std::runtime_error("unsupported cipher: " + name);
    return *alg;
}
}  // namespace

void to_json(nlohmann::json& j, const VaultMeta& m) {
    j = {{"v", m.v},       {"vault_id", m.vaultId}, {"rev", m.rev}, {"kdf", m.kdf},
         {"iter", m.iter}, {"salt", m.salt},        {"alg", m.alg}, {"key", m.key}};
    if (!m.entryAlg.empty()) j["entry_alg"] = m.entryAlg;
    if (!m.metaMac.empty())
        j["meta_mac"] = m.metaMac;
}

void from_json(const nlohmann::json& j, VaultMeta& m) {
    j.at("v").get_to(m.v);
    j.at("vault_id").get_to(m.vaultId);
    j.at("rev").get_to(m.rev);
    j.at("kdf").get_to(m.kdf);
    j.at("iter").get_to(m.iter);
    j.at("salt").get_to(m.salt);
    j.at("alg").get_to(m.alg);
    j.at("key").get_to(m.key);
    m.entryAlg = j.value("entry_alg", "");
    m.metaMac = j.value("meta_mac", "");
}

void to_json(nlohmann::json& j, const EntryRecord& e) {
    j = {{"id", e.id}, {"updated", e.updated}, {"deleted", e.deleted}, {"alg", e.alg}, {"data", e.data}, {"seq", e.seq}};
}

void from_json(const nlohmann::json& j, EntryRecord& e) {
    j.at("id").get_to(e.id);
    j.at("updated").get_to(e.updated);
    j.at("deleted").get_to(e.deleted);
    j.at("alg").get_to(e.alg);
    j.at("data").get_to(e.data);
    e.seq = j.value("seq", uint64_t{0});
}

namespace vaultformat {

bool isNewer(const EntryRecord& in, const EntryRecord& cur) {
    if (in.updated != cur.updated) return in.updated > cur.updated;
    return in.data > cur.data;  // std::string compares bytes (as unsigned char), like PROTOCOL.md §5
}

void requireKnownFormat(const VaultMeta& meta) {
    if (meta.v < 1 || meta.v > kFormatVersion)
        throw std::runtime_error("this vault uses format v" + std::to_string(meta.v) +
                                 ", which this app doesn't know: update the app");
}

bool fromTheFuture(const EntryRecord& in) {
    using namespace std::chrono;
    int64_t now = duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
    return in.updated > now + 86'400'000;
}

VaultMeta createMeta(const std::string& password, CipherAlg alg, std::string& vaultKey, int iterations) {
    VaultMeta m;
    m.v = kFormatVersion;
    m.vaultId = vaultcrypto::toHex(vaultcrypto::randomBytes(16));
    m.iter = iterations;
    m.salt = base64::encode(vaultcrypto::randomBytes(16));
    m.alg = cipherName(alg);
    vaultKey = vaultcrypto::randomBytes(32);
    std::string kek = deriveKek(password, m);
    m.key = makeCipher(alg)->seal(kek, vaultKey, kKeyAad);
    vaultcrypto::wipe(kek);
    signMeta(m, vaultKey);
    return m;
}

std::string deriveKek(const std::string& password, const VaultMeta& meta) {
    if (meta.kdf != "pbkdf2-sha256") throw std::runtime_error("unsupported kdf: " + meta.kdf);
    return vaultcrypto::pbkdf2Sha256(password, base64::decode(meta.salt), meta.iter);
}

std::string unwrapVaultKey(const std::string& password, const VaultMeta& meta) {
    std::string kek = deriveKek(password, meta);
    try {
        std::string key = makeCipher(algOf(meta.alg))->open(kek, meta.key, kKeyAad);
        vaultcrypto::wipe(kek);
        return key;
    } catch (const DecryptError&) {
        vaultcrypto::wipe(kek);
        throw WrongPassword();
    }
}

VaultMeta rewrap(const VaultMeta& meta, const std::string& vaultKey, const std::string& newPassword) {
    VaultMeta m = meta;
    m.rev = meta.rev + 1;
    m.salt = base64::encode(vaultcrypto::randomBytes(16));
    std::string kek = deriveKek(newPassword, m);
    m.key = makeCipher(algOf(m.alg))->seal(kek, vaultKey, kKeyAad);
    vaultcrypto::wipe(kek);
    signMeta(m, vaultKey);
    return m;
}

// A hash, not an HMAC of the vault key: entry ids are HMACs of it over any string a user types (§3)
std::string metaMacKey(const std::string& vaultKey) {
    return vaultcrypto::sha256(vaultKey + "pwvault/v2/meta-mac");
}

std::string metaMacMessage(const VaultMeta& m) {
    return "pwvault/v2/meta\n" + m.vaultId + "\n" + std::to_string(m.v) + "\n" + std::to_string(m.rev) + "\n" + m.kdf +
           "\n" + std::to_string(m.iter) + "\n" + m.salt + "\n" + m.alg + "\n" + m.key + "\n" + m.entryAlg;
}

namespace {
std::string macOf(const VaultMeta& m, const std::string& vaultKey) {
    std::string k = metaMacKey(vaultKey);
    std::string mac = vaultcrypto::toHex(vaultcrypto::hmacSha256(k, metaMacMessage(m)));
    vaultcrypto::wipe(k);
    return mac;
}
}  // namespace

void signMeta(VaultMeta& m, const std::string& vaultKey) {
    m.metaMac = m.v >= 2 ? macOf(m, vaultKey) : "";
}

bool metaVerifies(const VaultMeta& m, const std::string& vaultKey) {
    if (m.v < 2 || m.metaMac.size() != 64)
        return false;
    const std::string want = macOf(m, vaultKey);
    unsigned char diff = 0;  // constant time
    for (size_t i = 0; i < want.size(); i++)
        diff |= static_cast<unsigned char>(want[i] ^ m.metaMac[i]);
    return diff == 0;
}

std::string entryId(const std::string& vaultKey, const std::string& platform) {
    std::string lower = platform;
    std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return std::tolower(c); });
    return vaultcrypto::toHex(vaultcrypto::hmacSha256(vaultKey, lower).substr(0, 16));
}

std::string entryAad(const std::string& id, int64_t updated, bool deleted) {
    return "pwvault/v2/entry/" + id + "/" + std::to_string(updated) + "/" + (deleted ? "1" : "0");
}

std::string entryAadV1(const std::string& id) {
    return "pwvault/v1/entry/" + id;
}

EntryRecord sealEntry(const std::string& vaultKey, const Credential& cred, int64_t updated) {
    EntryRecord e;
    e.id = entryId(vaultKey, cred.platform);
    e.updated = updated;
    e.alg = cipherName(cred.alg);
    // ordered_json keeps platform, username, password order, matching the reference implementation byte for byte
    std::string plain =
        nlohmann::ordered_json{{"platform", cred.platform}, {"username", cred.username}, {"password", cred.password}}
            .dump();
    e.data = makeCipher(cred.alg)->seal(vaultKey, plain, entryAad(e.id, e.updated, false));
    vaultcrypto::wipe(plain);
    return e;
}

EntryRecord tombstone(const std::string& vaultKey, const std::string& id, int64_t updated) {
    EntryRecord e;
    e.id = id;
    e.updated = updated;
    e.deleted = true;
    e.alg = cipherName(CipherAlg::Aes256Gcm);
    e.data = makeCipher(CipherAlg::Aes256Gcm)->seal(vaultKey, "", entryAad(id, updated, true));
    return e;
}

namespace {
Credential parsePlain(std::string& plain, CipherAlg alg) {
    auto j = nlohmann::json::parse(plain);
    vaultcrypto::wipe(plain);
    return Credential{j.at("platform"), j.at("username"), j.at("password"), alg};
}
}  // namespace

std::optional<Credential> openEntry(const std::string& vaultKey, const EntryRecord& rec, int v) {
    const CipherAlg alg = algOf(rec.alg);
    auto cipher = makeCipher(alg);
    if (v < 2) {  // a v1 vault, about to be converted: v1 records, and v2 ones from a conversion cut short
        if (rec.deleted)
            return std::nullopt;
        std::string plain;
        try {
            plain = cipher->open(vaultKey, rec.data, entryAadV1(rec.id));
        } catch (const DecryptError&) {
            plain = cipher->open(vaultKey, rec.data, entryAad(rec.id, rec.updated, false));
        }
        return parsePlain(plain, alg);
    }
    std::string plain = cipher->open(vaultKey, rec.data, entryAad(rec.id, rec.updated, rec.deleted));
    if (rec.deleted) {
        if (!plain.empty())
            throw DecryptError();  // a tombstone seals the empty plaintext
        return std::nullopt;
    }
    return parsePlain(plain, alg);
}

bool entryVerifies(const std::string& vaultKey, const EntryRecord& rec, int v) {
    if (v < 2)
        return true;  // v1 envelopes can't be checked; that's why v2 exists
    try {
        openEntry(vaultKey, rec, v);
        return true;
    } catch (const std::exception&) {  // DecryptError, an unknown alg, a plaintext that isn't an entry
        return false;
    }
}

std::optional<EntryRecord> upgradeRecord(const std::string& vaultKey, const EntryRecord& rec) {
    if (entryVerifies(vaultKey, rec, 2))
        return std::nullopt;  // already v2
    if (rec.updated == INT64_MAX)
        return std::nullopt;
    if (rec.deleted) {
        if (!rec.data.empty())
            return std::nullopt;
        return tombstone(vaultKey, rec.id, rec.updated + 1);
    }
    try {
        auto cipher = makeCipher(algOf(rec.alg));
        std::string plain = cipher->open(vaultKey, rec.data, entryAadV1(rec.id));
        Credential c = parsePlain(plain, algOf(rec.alg));
        EntryRecord out = sealEntry(vaultKey, c, rec.updated + 1);
        vaultcrypto::wipe(c.password);
        if (out.id != rec.id)
            return std::nullopt;  // the plaintext belongs to another id: not this record's
        return out;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

}  // namespace vaultformat
