package com.smartcard.simulator.infrastructure.storage;

import java.util.List;
import java.util.Optional;

/**
 * Persistence port for encrypted virtual card snapshots keyed by cardId.
 * Allows switching between local disk storage and cloud object/database stores.
 */
public interface CardStateStore {

    Optional<byte[]> load(String cardId);

    void save(String cardId, byte[] encryptedSnapshot);

    void delete(String cardId);

    default List<String> listCardIds() {
        return List.of();
    }
}
