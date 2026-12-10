package com.smartcard.simulator.infrastructure.storage;

import com.smartcard.simulator.api.exception.ErrorCode;
import com.smartcard.simulator.api.exception.SimulatorException;
import com.smartcard.simulator.config.SimulatorProperties;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Stores encrypted virtual card snapshots on local disk under simulator.storage.local-dir.
 */
@Component
public class LocalFileCardStateStore implements CardStateStore {

    private static final Pattern SAFE_CARD_ID = Pattern.compile("^[A-Za-z0-9._-]+$");

    private final SimulatorProperties properties;

    public LocalFileCardStateStore(SimulatorProperties properties) {
        this.properties = properties;
    }

    @Override
    public Optional<byte[]> load(String cardId) {
        if (!isActive(cardId)) {
            return Optional.empty();
        }
        Path filePath = resolveCardPath(cardId);
        if (!Files.exists(filePath)) {
            return Optional.empty();
        }
        try {
            return Optional.of(Files.readAllBytes(filePath));
        } catch (IOException e) {
            throw new SimulatorException(ErrorCode.SIMULATOR_INTERNAL_ERROR,
                    "Failed to read local card snapshot for cardId=" + cardId, e.getMessage());
        }
    }

    @Override
    public void save(String cardId, byte[] encryptedSnapshot) {
        if (!isActive(cardId)) {
            return;
        }
        Path target = resolveCardPath(cardId);
        try {
            Path parent = target.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            Path tempFile = Files.createTempFile(
                    parent != null ? parent : target.toAbsolutePath().getParent(),
                    target.getFileName().toString() + ".",
                    ".tmp");
            try {
                Files.write(tempFile, encryptedSnapshot);
                try {
                    Files.move(tempFile, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                } catch (AtomicMoveNotSupportedException e) {
                    Files.move(tempFile, target, StandardCopyOption.REPLACE_EXISTING);
                }
            } catch (IOException e) {
                Files.deleteIfExists(tempFile);
                throw e;
            }
        } catch (IOException e) {
            throw new SimulatorException(ErrorCode.SIMULATOR_INTERNAL_ERROR,
                    "Failed to persist local card snapshot for cardId=" + cardId, e.getMessage());
        }
    }

    @Override
    public void delete(String cardId) {
        if (!isActive(cardId)) {
            return;
        }
        Path target = resolveCardPath(cardId);
        try {
            Files.deleteIfExists(target);
        } catch (IOException e) {
            throw new SimulatorException(ErrorCode.SIMULATOR_INTERNAL_ERROR,
                    "Failed to delete local card snapshot for cardId=" + cardId, e.getMessage());
        }
    }

    @Override
    public List<String> listCardIds() {
        if (!properties.getStorage().isEnabled()) {
            return List.of();
        }
        Path baseDir = Paths.get(properties.getStorage().getLocalDir()).toAbsolutePath().normalize();
        if (!Files.isDirectory(baseDir)) {
            return List.of();
        }
        try (Stream<Path> files = Files.list(baseDir)) {
            return files
                    .filter(Files::isRegularFile)
                    .map(p -> p.getFileName().toString())
                    .filter(name -> name.endsWith(".enc"))
                    .map(name -> name.substring(0, name.length() - 4))
                    .sorted()
                    .toList();
        } catch (IOException e) {
            throw new SimulatorException(ErrorCode.SIMULATOR_INTERNAL_ERROR,
                    "Failed to list local card snapshots", e.getMessage());
        }
    }

    private boolean isActive(String cardId) {
        return properties.getStorage().isEnabled() && cardId != null && !cardId.isBlank();
    }

    private Path resolveCardPath(String cardId) {
        String trimmed = cardId.trim();
        if (!SAFE_CARD_ID.matcher(trimmed).matches() || trimmed.contains("..")) {
            throw new SimulatorException(ErrorCode.INVALID_REQUEST,
                    "Invalid cardId for local snapshot storage: " + cardId);
        }
        Path baseDir = Paths.get(properties.getStorage().getLocalDir()).toAbsolutePath().normalize();
        Path resolved = baseDir.resolve(trimmed + ".enc").normalize();
        if (!resolved.startsWith(baseDir)) {
            throw new SimulatorException(ErrorCode.INVALID_REQUEST,
                    "Invalid resolved snapshot path for cardId=" + cardId);
        }
        return resolved;
    }
}
