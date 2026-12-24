'use strict';

export enum SupportedContentEncoding {
    AES_128_GCM = 'aes128gcm',
}

export enum SupportedUrgency {
    VERY_LOW = 'very-low',
    LOW = 'low',
    NORMAL = 'normal',
    HIGH = 'high',
}

/** Default TTL is 4 weeks (seconds). */
export const DEFAULT_TTL = 2419200;

/**
 * Default record size (RFC8188 `rs`) for aes128gcm.
 * For Web Push (RFC8291), a single record is required, but `rs` still appears in the body header.
 */
export const DEFAULT_RS = 4096;

/** Minimum valid `rs` for aes128gcm per RFC8188 (must be >= 18). */
export const MIN_RS = 18;

/** Maximum valid `rs`: RFC8188 encodes it as an unsigned 32-bit integer. */
export const MAX_RS = 0xffffffff;

/**
 * Default limit for the encrypted request body, in octets. Push services must accept bodies up to
 * this size (RFC8030 section 7.2) but may reject larger ones with 413.
 * It leaves 3993 octets for payload plus padding (RFC8291 section 4).
 */
export const DEFAULT_MAX_BODY_SIZE = 4096;
