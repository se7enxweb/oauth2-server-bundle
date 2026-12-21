<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\OpenIdConnect;

/**
 * JSON Web Tokens (RFC 7519) in the compact JWS form (RFC 7515) for OpenID Connect ID tokens: RS256 (RSA PKCS#1 v1.5,
 * SHA-256) and ES256 (ECDSA P-256, SHA-256) through ext-openssl, the public half of a key as a JSON Web Key (RFC 7517),
 * its RFC 7638 thumbprint, and verification against a key set.
 *
 * "none" and the HMAC algorithms are never accepted: a token is verified only with the public key of its kid and of
 * the algorithm that key was made for (RFC 8725, section 3.1).
 *
 * @author 7x <partners@se7enx.com>
 */
final class Jwt
{
    public const RS256 = 'RS256';
    public const ES256 = 'ES256';

    /**
     * The algorithms a key can be made for.
     *
     * @return string[]
     */
    public static function algorithms(): array
    {
        return [self::RS256, self::ES256];
    }

    /**
     * base64url without padding (RFC 7515, section 2).
     */
    public static function base64UrlEncode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    /**
     * @return string|false false when it is no base64url text
     */
    public static function base64UrlDecode(string $data): string|false
    {
        if (!preg_match('/^[A-Za-z0-9_-]*$/', $data)) {
            return false;
        }
        $padding = \strlen($data) % 4;
        if (1 === $padding) {
            return false;
        }
        if (0 !== $padding) {
            $data .= str_repeat('=', 4 - $padding);
        }

        return base64_decode(strtr($data, '-_', '+/'), true);
    }

    /**
     * A signed token.
     *
     * @param array<string, mixed> $claims the payload
     * @param string $privateKeyPem the PEM of the private key
     * @param string $alg RS256 or ES256, the algorithm the key was made for
     * @param string $kid the key's id, named in the header
     *
     * @return string header.payload.signature
     *
     * @throws \RuntimeException when openssl cannot sign
     */
    public static function encode(array $claims, string $privateKeyPem, string $alg, string $kid): string
    {
        if (!\in_array($alg, self::algorithms(), true)) {
            throw new \RuntimeException("JWT: unsupported algorithm $alg");
        }
        $header = ['alg' => $alg, 'typ' => 'JWT', 'kid' => $kid];
        $input = self::base64UrlEncode(self::json($header)) . '.' . self::base64UrlEncode(self::json($claims));
        $key = openssl_pkey_get_private($privateKeyPem);
        if (false === $key) {
            throw new \RuntimeException('JWT: the signing key cannot be read');
        }
        $signature = '';
        if (!openssl_sign($input, $signature, $key, \OPENSSL_ALGO_SHA256)) {
            throw new \RuntimeException('JWT: openssl could not sign');
        }
        if (self::ES256 === $alg) {
            $signature = self::derToRaw($signature, 32);
        }

        return $input . '.' . self::base64UrlEncode($signature);
    }

    /**
     * The header and claims of a token whose signature one of $jwks verifies; null when none does, when the token is
     * malformed, or when its algorithm is not the one of the key with its kid. Expiry and the other claims are not
     * checked here (the caller decides: an id_token_hint may have expired).
     *
     * @param array<string, mixed> $jwks a JWK set: array( 'keys' => array( jwk, ... ) ), as self::publicJwk() makes them
     *
     * @return array{header: array<string, mixed>, claims: array<string, mixed>}|null
     */
    public static function decodeVerified(mixed $token, array $jwks): ?array
    {
        if (!\is_string($token) || \strlen($token) > 16384) {
            return null;
        }
        $parts = explode('.', $token);
        if (3 !== \count($parts)) {
            return null;
        }
        $headerJson = self::base64UrlDecode($parts[0]);
        $claimsJson = self::base64UrlDecode($parts[1]);
        $signature = self::base64UrlDecode($parts[2]);
        if (false === $headerJson || false === $claimsJson || false === $signature || '' === $signature) {
            return null;
        }
        $header = self::object(json_decode($headerJson, true));
        $claims = self::object(json_decode($claimsJson, true));
        $alg = $header['alg'] ?? null;
        if (null === $claims || !\is_string($alg) || !\in_array($alg, self::algorithms(), true)) {
            return null;
        }
        /** @var array<string, mixed> $header */
        $kid = isset($header['kid']) && \is_string($header['kid']) ? $header['kid'] : null;
        $keys = isset($jwks['keys']) && \is_array($jwks['keys']) ? $jwks['keys'] : [];
        /** @var mixed $item */
        foreach ($keys as $item) {
            $jwk = self::object($item);
            if (null === $jwk || ($jwk['alg'] ?? null) !== $alg) {
                continue;
            }
            $jwkKid = OpenIdConnect::string($jwk['kid'] ?? null);
            if (null !== $kid && (null === $jwkKid || !hash_equals($jwkKid, $kid))) {
                continue;
            }
            $pem = self::jwkToPem($jwk);
            if (null === $pem) {
                continue;
            }
            $raw = $signature;
            if (self::ES256 === $alg) {
                if (64 !== \strlen($raw)) {
                    continue;
                }
                $raw = self::rawToDer($raw);
            }
            if (1 === openssl_verify($parts[0] . '.' . $parts[1], $raw, $pem, \OPENSSL_ALGO_SHA256)) {
                return ['header' => $header, 'claims' => $claims];
            }
        }

        return null;
    }

    /**
     * A new private key for $alg, as PEM.
     *
     * @param string $alg RS256 (RSA 2048 bits) or ES256 (P-256)
     *
     * @throws \RuntimeException
     */
    public static function generatePrivateKey(string $alg): string
    {
        if (self::ES256 === $alg) {
            $options = ['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1'];
        } elseif (self::RS256 === $alg) {
            $options = ['private_key_type' => \OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048];
        } else {
            throw new \RuntimeException("JWT: unsupported algorithm $alg");
        }
        $key = openssl_pkey_new($options);
        $pem = '';
        if (false === $key || !openssl_pkey_export($key, $pem)) {
            throw new \RuntimeException('JWT: openssl could not make a key (' . openssl_error_string() . ')');
        }

        return $pem;
    }

    /**
     * The public JSON Web Key of a private key.
     *
     * @return array<string, string>|null null when the key cannot be read or is not of $alg's type
     */
    public static function publicJwk(string $privateKeyPem, string $alg, string $kid): ?array
    {
        $key = openssl_pkey_get_private($privateKeyPem);
        if (false === $key) {
            return null;
        }
        $details = openssl_pkey_get_details($key);
        if (false === $details) {
            return null;
        }
        $rsa = self::object($details['rsa'] ?? null);
        $ec = self::object($details['ec'] ?? null);
        if (self::RS256 === $alg && null !== $rsa && isset($rsa['n'], $rsa['e']) && \is_string($rsa['n']) && \is_string($rsa['e'])) {
            return ['kty' => 'RSA', 'use' => 'sig', 'alg' => $alg, 'kid' => $kid,
                'n' => self::base64UrlEncode($rsa['n']),
                'e' => self::base64UrlEncode($rsa['e'])];
        }
        if (self::ES256 === $alg && null !== $ec && isset($ec['x'], $ec['y']) && \is_string($ec['x']) && \is_string($ec['y'])) {
            return ['kty' => 'EC', 'use' => 'sig', 'alg' => $alg, 'kid' => $kid, 'crv' => 'P-256',
                'x' => self::base64UrlEncode(str_pad($ec['x'], 32, "\0", \STR_PAD_LEFT)),
                'y' => self::base64UrlEncode(str_pad($ec['y'], 32, "\0", \STR_PAD_LEFT))];
        }

        return null;
    }

    /**
     * The key id of a public JWK: its RFC 7638 thumbprint (SHA-256, base64url), so the same key always has the same id.
     *
     * @param array<string, mixed> $jwk
     */
    public static function thumbprint(array $jwk): string
    {
        $value = static fn (string $name): string => isset($jwk[$name]) && \is_string($jwk[$name]) ? $jwk[$name] : '';
        if ('EC' === $value('kty')) {
            $members = ['crv' => $value('crv'), 'kty' => 'EC', 'x' => $value('x'), 'y' => $value('y')];
        } else {
            $members = ['e' => $value('e'), 'kty' => 'RSA', 'n' => $value('n')];
        }

        return self::base64UrlEncode(hash('sha256', self::json($members), true));
    }

    /**
     * The PEM of the public key a JWK describes.
     *
     * @param array<string, mixed> $jwk
     */
    public static function jwkToPem(array $jwk): ?string
    {
        $kty = OpenIdConnect::string($jwk['kty'] ?? null);
        $member = static fn (string $name): ?string => isset($jwk[$name]) && \is_string($jwk[$name]) ? $jwk[$name] : null;
        $nText = $member('n');
        $eText = $member('e');
        $xText = $member('x');
        $yText = $member('y');
        if ('RSA' === $kty && null !== $nText && null !== $eText) {
            $n = self::base64UrlDecode($nText);
            $e = self::base64UrlDecode($eText);
            if (false === $n || false === $e || '' === $n || '' === $e) {
                return null;
            }
            $rsaPublicKey = self::derSequence(self::derInteger($n) . self::derInteger($e));
            // AlgorithmIdentifier rsaEncryption (1.2.840.113549.1.1.1), NULL parameters
            $algorithm = self::derSequence("\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00");
            $der = self::derSequence($algorithm . "\x03" . self::derLength(\strlen($rsaPublicKey) + 1) . "\x00" . $rsaPublicKey);
        } elseif ('EC' === $kty && 'P-256' === $member('crv') && null !== $xText && null !== $yText) {
            $x = self::base64UrlDecode($xText);
            $y = self::base64UrlDecode($yText);
            if (false === $x || false === $y || 32 !== \strlen($x) || 32 !== \strlen($y)) {
                return null;
            }
            // AlgorithmIdentifier id-ecPublicKey (1.2.840.10045.2.1) with the curve prime256v1 (1.2.840.10045.3.1.7)
            $algorithm = self::derSequence("\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07");
            $point = "\x04" . $x . $y;
            $der = self::derSequence($algorithm . "\x03" . self::derLength(\strlen($point) + 1) . "\x00" . $point);
        } else {
            return null;
        }

        return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n";
    }

    /**
     * An ECDSA signature as openssl makes it (DER: SEQUENCE of two INTEGERs) in the JWS form, r and s of $size bytes each.
     *
     * @throws \RuntimeException
     */
    public static function derToRaw(string $der, int $size): string
    {
        $offset = 0;
        if (0x30 !== self::readByte($der, $offset)) {
            throw new \RuntimeException('JWT: not an ECDSA signature');
        }
        self::readLength($der, $offset);
        $raw = '';
        for ($i = 0; $i < 2; ++$i) {
            if (0x02 !== self::readByte($der, $offset)) {
                throw new \RuntimeException('JWT: not an ECDSA signature');
            }
            $length = self::readLength($der, $offset);
            $integer = ltrim(substr($der, $offset, $length), "\0");
            $offset += $length;
            if (\strlen($integer) > $size) {
                throw new \RuntimeException('JWT: not an ECDSA signature');
            }
            $raw .= str_pad($integer, $size, "\0", \STR_PAD_LEFT);
        }

        return $raw;
    }

    /**
     * A JWS ECDSA signature (r and s, the same length) as the DER openssl verifies.
     */
    public static function rawToDer(string $raw): string
    {
        $half = intdiv(\strlen($raw), 2);

        return self::derSequence(self::derInteger(substr($raw, 0, $half)) . self::derInteger(substr($raw, $half)));
    }

    /**
     * A decoded JSON object as an array with string keys, null when it is no object.
     *
     * @return array<string, mixed>|null
     */
    public static function object(mixed $value): ?array
    {
        if (!\is_array($value)) {
            return null;
        }
        $object = [];
        /** @var mixed $item */
        foreach ($value as $name => $item) {
            /** @psalm-suppress MixedAssignment the members of a JSON object are mixed by nature */
            $object[(string) $name] = $item;
        }

        return $object;
    }

    /** JSON as the tokens carry it: no escaped slashes, UTF-8 as it is */
    public static function json(mixed $value): string
    {
        return (string) json_encode($value, \JSON_UNESCAPED_SLASHES | \JSON_UNESCAPED_UNICODE);
    }

    private static function derInteger(string $bytes): string
    {
        $bytes = ltrim($bytes, "\0");
        if ('' === $bytes || \ord($bytes[0]) > 0x7F) {
            $bytes = "\0" . $bytes;
        }

        return "\x02" . self::derLength(\strlen($bytes)) . $bytes;
    }

    private static function derSequence(string $content): string
    {
        return "\x30" . self::derLength(\strlen($content)) . $content;
    }

    private static function derLength(int $length): string
    {
        if ($length < 0x80) {
            return \chr($length & 0x7F);
        }
        $bytes = ltrim(pack('N', $length), "\0");

        return \chr((0x80 | \strlen($bytes)) & 0xFF) . $bytes;
    }

    private static function readByte(string $data, int &$offset): int
    {
        if ($offset >= \strlen($data)) {
            throw new \RuntimeException('JWT: truncated signature');
        }

        return \ord($data[$offset++]);
    }

    private static function readLength(string $data, int &$offset): int
    {
        $length = self::readByte($data, $offset);
        if ($length < 0x80) {
            return $length;
        }
        $count = $length & 0x7F;
        if ($count < 1 || $count > 2) {
            throw new \RuntimeException('JWT: unsupported length');
        }
        $length = 0;
        for ($i = 0; $i < $count; ++$i) {
            $length = ($length << 8) | self::readByte($data, $offset);
        }

        return $length;
    }
}
