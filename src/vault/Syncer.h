#ifndef SYNCER_H
#define SYNCER_H

#include <string>

#include "IVaultStore.h"

// Local and remote hold different vaults (different vault_id). Never merged automatically.
class VaultMismatch : public std::runtime_error {
   public:
    using std::runtime_error::runtime_error;
};

// Two-way sync between any two stores: docs/PROTOCOL.md §8. Cursors live in the JSON file at `statePath`, one pair
// per host, under `hostId` (the hex SHA-256 of the host's server cert).
// With `vaultKey` (an unlocked client) it's a keyed sync: a remote meta or record that doesn't verify is never written
// locally; a forged meta is overwritten on the host with ours, and forged records are appended to `forged` for the
// caller to repair. Without it, a keyless copy under §5 (--serve, a device before its first unlock).
// Throws StoreUnavailable if the remote is unreachable, VaultMismatch for a different vault.
// Returns true if anything changed locally (caller should re-read).
bool syncStores(IVaultStore& local,
                IVaultStore& remote,
                const std::string& statePath,
                const std::string& hostId,
                const std::string* vaultKey = nullptr,
                std::vector<EntryRecord>* forged = nullptr);

// POST /entries limits (§7): at most 32 records and 16 KB per request.
void putInBatches(IVaultStore& to, const std::vector<EntryRecord>& entries);

// Drops a host's cursors (forget host, PROTOCOL.md §10). A missing file is fine.
void forgetCursors(const std::string& statePath, const std::string& hostId);

#endif  // SYNCER_H
