#ifndef VAULT_FORMAT_H
#define VAULT_FORMAT_H

// docs/PROTOCOL.md §1–5 in C++: the data types every store and client shares, and the pure
// functions that encrypt/decrypt them. No I/O here.

#include <cstdint>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>

#include "Crypto.h"

constexpr int kDefaultKdfIterations = 600000;
constexpr int kFormatVersion = 2;  // §3 meta.v: the vault format this build writes (it reads v1 only to convert it)

struct VaultMeta {
    int v = 1;
    std::string vaultId;
    int rev = 1;
    std::string kdf = "pbkdf2-sha256";
    int iter = kDefaultKdfIterations;
    std::string salt;  // base64
    std::string alg;   // cipher of `key`
    std::string key;   // AEAD blob of the vault key
    std::string entryAlg;  // cipher for new entries on every device; "" = aes-256-gcm (PROTOCOL.md §3)
    std::string metaMac;   // v2: hex HMAC under a key from the vault key, over every field above (§3)
};

struct EntryRecord {
    std::string id;
    int64_t updated = 0;
    bool deleted = false;
    std::string alg;
    std::string data;  // AEAD blob (a v1 tombstone: "")
    uint64_t seq = 0;  // assigned by the store that holds it
};

struct Credential {
    std::string platform;
    std::string username;
    std::string password;
    CipherAlg alg = CipherAlg::Aes256Gcm;
};

// Thrown by unwrapVaultKey() for a wrong master password.
class WrongPassword : public std::runtime_error {
   public:
    WrongPassword() : std::runtime_error("wrong master password") {
    }
};

void to_json(nlohmann::json& j, const VaultMeta& m);
void from_json(const nlohmann::json& j, VaultMeta& m);
void to_json(nlohmann::json& j, const EntryRecord& e);
void from_json(const nlohmann::json& j, EntryRecord& e);

namespace vaultformat {

// §5: does `in` replace `cur`?
bool isNewer(const EntryRecord& in, const EntryRecord& cur);

// §5: `updated` more than 24 h ahead of this machine's clock; stores skip such records.
bool fromTheFuture(const EntryRecord& in);

// §3: throws for a vault format this build doesn't implement (its records would be wrong ones).
void requireKnownFormat(const VaultMeta& meta);

// §3. Returns the new meta; writes the fresh random vault key to `vaultKey`.
VaultMeta createMeta(const std::string& password,
                     CipherAlg alg,
                     std::string& vaultKey,
                     int iterations = kDefaultKdfIterations);
std::string deriveKek(const std::string& password, const VaultMeta& meta);
std::string unwrapVaultKey(const std::string& password, const VaultMeta& meta);  // throws WrongPassword
VaultMeta rewrap(const VaultMeta& meta, const std::string& vaultKey, const std::string& newPassword);
// §3 meta_mac: sets it on a v2 meta (clears it on v1, which has none); and whether a meta carries a valid one.
std::string metaMacKey(const std::string& vaultKey);
std::string metaMacMessage(const VaultMeta& meta);
void signMeta(VaultMeta& meta, const std::string& vaultKey);
bool metaVerifies(const VaultMeta& meta, const std::string& vaultKey);

// §4. Records are written in v2 only; `v` (the vault's meta.v) says how to read one.
std::string entryId(const std::string& vaultKey, const std::string& platform);
std::string entryAad(const std::string& id, int64_t updated, bool deleted);  // §2, v2
std::string entryAadV1(const std::string& id);
EntryRecord sealEntry(const std::string& vaultKey, const Credential& cred, int64_t updated);
EntryRecord tombstone(const std::string& vaultKey, const std::string& id, int64_t updated);
// nullopt = tombstone. Throws DecryptError for a record that doesn't open, which in v2 means forged or tampered.
std::optional<Credential> openEntry(const std::string& vaultKey, const EntryRecord& rec, int v = kFormatVersion);
bool entryVerifies(const std::string& vaultKey, const EntryRecord& rec, int v = kFormatVersion);  // §8 keyed pull
// §3 conversion: the v2 version (updated + 1) of a record that opens under v1; nullopt if it's already v2 or opens
// under neither.
std::optional<EntryRecord> upgradeRecord(const std::string& vaultKey, const EntryRecord& rec);

}  // namespace vaultformat

#endif  // VAULT_FORMAT_H
