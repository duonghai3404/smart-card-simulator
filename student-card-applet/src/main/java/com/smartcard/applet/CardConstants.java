package com.smartcard.applet;

/**
 * CardConstants defines CLA, INS, Status Words, and Protocol parameters
 * according to the Smart Student Card Design Specification.
 */
public final class CardConstants {

    // -------------------------------------------------------------
    // CLA DEFINITION
    // -------------------------------------------------------------
    public static final byte CLA_PROPRIETARY            = (byte) 0x80;
    public static final byte CLA_PROPRIETARY_CHAIN      = (byte) 0x90;
    public static final byte CLA_ISO7816                = (byte) 0x00;

    // -------------------------------------------------------------
    // INS DEFINITIONS (Priority 0)
    // -------------------------------------------------------------
    public static final byte INS_INITIALIZE_CARD        = (byte) 0x10;
    public static final byte INS_GET_CARD_INFO          = (byte) 0x11;
    public static final byte INS_GET_CARD_STATUS        = (byte) 0x12;

    public static final byte INS_VERIFY_PIN             = (byte) 0x20;
    public static final byte INS_CHANGE_PIN             = (byte) 0x21;
    public static final byte INS_GET_PIN_STATUS         = (byte) 0x22;
    public static final byte INS_RESET_PIN              = (byte) 0x23;

    public static final byte INS_GENERATE_KEY_PAIR      = (byte) 0x30;
    public static final byte INS_GET_PUBLIC_KEY         = (byte) 0x31;
    public static final byte INS_GET_TRANSACTION_COUNTER= (byte) 0x32;
    public static final byte INS_GET_RSA_PUBLIC_KEY     = (byte) 0x33;
    public static final byte INS_AUTHENTICATE_CARD      = (byte) 0x34;
    public static final byte INS_GENERATE_RSA_KEY_PAIR  = (byte) 0x35;

    public static final byte INS_SET_PROFILE            = (byte) 0x40;
    public static final byte INS_GET_PROFILE            = (byte) 0x41;
    public static final byte INS_WRITE_PHOTO            = (byte) 0x42;
    public static final byte INS_READ_PHOTO             = (byte) 0x43;
    public static final byte INS_GET_PHOTO_INFO         = (byte) 0x44;
    public static final byte INS_CLEAR_PHOTO            = (byte) 0x45;

    public static final byte INS_SIGN_TRANSACTION       = (byte) 0x50;
    public static final byte INS_GET_CARD_CAPABILITIES  = (byte) 0x51;

    public static final byte INS_BLOCK_CARD             = (byte) 0x60;
    public static final byte INS_UNBLOCK_CARD           = (byte) 0x61;
    public static final byte INS_TERMINATE_CARD         = (byte) 0x62;

    // -------------------------------------------------------------
    // CARD STATES
    // -------------------------------------------------------------
    public static final byte STATE_UNINITIALIZED        = (byte) 0x00;
    public static final byte STATE_INITIALIZED          = (byte) 0x01;
    public static final byte STATE_ACTIVE               = (byte) 0x02;
    public static final byte STATE_BLOCKED              = (byte) 0x03;
    public static final byte STATE_TERMINATED           = (byte) 0x04;

    // -------------------------------------------------------------
    // STATUS WORDS (Application Specific: 0x9Axx)
    // -------------------------------------------------------------
    public static final short SW_SUCCESS                = (short) 0x9000;
    public static final short SW_CARD_NOT_INITIALIZED   = (short) 0x9A01;
    public static final short SW_CARD_BLOCKED           = (short) 0x9A02;
    public static final short SW_CARD_TERMINATED        = (short) 0x9A03;
    public static final short SW_KEY_PAIR_NOT_INIT      = (short) 0x9A04;
    public static final short SW_KEY_PAIR_ALREADY_INIT  = (short) 0x9A05;
    public static final short SW_INVALID_PIN_FORMAT     = (short) 0x9A06;
    public static final short SW_INVALID_TRANSACTION_PAYLOAD = (short) 0x9A07;
    public static final short SW_COUNTER_OVERFLOW       = (short) 0x9A08;
    public static final short SW_PROFILE_NOT_INIT       = (short) 0x9A09;
    public static final short SW_UNSUPPORTED_CRYPTO     = (short) 0x9A0A;
    public static final short SW_CARD_ALREADY_INIT      = (short) 0x9A0B;
    public static final short SW_PHOTO_NOT_INIT         = (short) 0x9A0C;
    public static final short SW_PIN_CHANGE_REQUIRED    = (short) 0x9A0D;
    public static final short SW_RSA_KEY_NOT_INIT       = (short) 0x9A0E;
    public static final short SW_RSA_KEY_ALREADY_INIT   = (short) 0x9A0F;

    // ISO Standard SWs
    public static final short SW_WRONG_LENGTH           = (short) 0x6700;
    public static final short SW_SECURITY_STATUS_NOT_SATISFIED = (short) 0x6982;
    public static final short SW_AUTH_BLOCKED           = (short) 0x6983;
    public static final short SW_CONDITIONS_NOT_SATISFIED = (short) 0x6985;
    public static final short SW_COMMAND_NOT_ALLOWED    = (short) 0x6986;
    public static final short SW_WRONG_DATA             = (short) 0x6A80;
    public static final short SW_INS_NOT_SUPPORTED      = (short) 0x6D00;
    public static final short SW_CLA_NOT_SUPPORTED      = (short) 0x6E00;

    // -------------------------------------------------------------
    // SIZES & LIMITS
    // -------------------------------------------------------------
    public static final byte PROTOCOL_VERSION           = (byte) 0x01;
    public static final byte CREDENTIAL_VERSION         = (byte) 0x01;

    public static final byte PIN_MIN_LENGTH             = 6;
    public static final byte PIN_MAX_LENGTH             = 6;
    public static final byte PIN_MAX_ATTEMPTS           = 9;

    public static final short CARD_ID_LENGTH            = 16;
    public static final short STUDENT_ID_MAX_LENGTH     = 32;
    public static final short PROFILE_MAX_LENGTH        = 1024;
    public static final short PROFILE_CHUNK_SIZE        = 200;
    public static final short PHOTO_MAX_LENGTH          = 15360; // 15 KB
    public static final short PHOTO_CHUNK_SIZE          = 250;

    public static final short RAW_TRANSACTION_PAYLOAD_LEN = 116;
    public static final short SIGNED_PAYLOAD_LEN         = 120; // 116 + 4 bytes counter
    public static final short RAW_SIGNATURE_LEN          = 64;  // R (32) + S (32)
    public static final short EC_PUBLIC_KEY_UNCOMPRESSED_LEN = 65; // 04 || X(32) || Y(32)

    // RSA card authentication (INS 0x33/0x34/0x35). jCardSim supports RSA-1024 only;
    // production hardware cards would use RSA-2048+.
    public static final short RSA_KEY_SIZE_BITS          = 1024;
    public static final short RSA_MODULUS_LEN            = 128; // 1024 bits
    public static final short RSA_SIGNATURE_LEN          = 128; // PKCS#1 v1.5 signature size
    public static final int RSA_PUBLIC_EXPONENT        = 65537;
    public static final short AUTH_CHALLENGE_MIN_LEN     = 16;
    public static final short AUTH_CHALLENGE_MAX_LEN     = 200;

    public static final byte ALG_ECDSA_P256             = (byte) 0x01;
    public static final byte ALG_RSA                    = (byte) 0x02;

    // -------------------------------------------------------------
    // CARD CAPABILITIES (GET_CARD_CAPABILITIES 0x51)
    // -------------------------------------------------------------
    public static final byte APPLET_VERSION_MAJOR       = (byte) 0x01;
    public static final byte APPLET_VERSION_MINOR       = (byte) 0x00;
    public static final short CAP_ECDSA_P256            = (short) 0x0001; // Bit 0
    public static final short CAP_AES                   = (short) 0x0002; // Bit 1
    public static final short CAP_SHA256                = (short) 0x0004; // Bit 2
    public static final short CAP_AES_GCM               = (short) 0x0008; // Bit 3
    public static final short CAP_TRANSACTION_COUNTER   = (short) 0x0010; // Bit 4
    public static final short CAP_RSA_AUTH              = (short) 0x0020; // Bit 5 (RSA-1024-SHA256 card authentication)
    public static final short SHORT_APDU_MAX_DATA_LEN   = (short) 255;

    // -------------------------------------------------------------
    // STUDENT PROFILE TLV SCHEMA (Version 1)
    // -------------------------------------------------------------
    public static final byte PROFILE_SCHEMA_VERSION     = (byte) 0x01;
    public static final byte PROFILE_TAG_STUDENT_CODE   = (byte) 0x01;
    public static final byte PROFILE_TAG_FULL_NAME      = (byte) 0x02;
    public static final byte PROFILE_TAG_EMAIL          = (byte) 0x03;
    public static final byte PROFILE_TAG_FACULTY        = (byte) 0x04;
    public static final byte PROFILE_TAG_MAJOR          = (byte) 0x05;
    public static final byte PROFILE_TAG_CLASS_NAME     = (byte) 0x06;
    public static final byte PROFILE_TAG_ACADEMIC_YEAR  = (byte) 0x07;
    public static final byte PROFILE_TAG_CARD_SERIAL    = (byte) 0x08;

    private CardConstants() {
        // Prevent instantiation
    }
}
