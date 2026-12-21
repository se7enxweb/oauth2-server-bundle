<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\OpenIdConnect;

/**
 * The signing key set in a file (by default %kernel.project_dir%/var/oauth2/openid-keys.json), encrypted with
 * XSalsa20-Poly1305 (sodium secretbox) under a key derived from the bundle's encryption key, written atomically (a
 * temporary file renamed over it) under an exclusive lock, with the permissions 0600.
 *
 * @author 7x <partners@se7enx.com>
 */
final class FileKeyStore implements KeyStoreInterface
{
    private const PREFIX = 'oidc1:';

    /** @var string */
    private $path;

    /** @var string */
    private $key;

    /**
     * @param string $path the file
     * @param string $secret the bundle's encryption key (or any secret of the installation that does not change)
     */
    public function __construct(string $path, string $secret)
    {
        $this->path = $path;
        $this->key = sodium_crypto_generichash('league-oauth2-server-openid-keys|' . $secret, '', \SODIUM_CRYPTO_SECRETBOX_KEYBYTES);
    }

    public function read(): ?string
    {
        if (!is_file($this->path)) {
            return null;
        }
        $data = (string) file_get_contents($this->path);
        if (!str_starts_with($data, self::PREFIX)) {
            return null;
        }
        $raw = base64_decode(substr($data, \strlen(self::PREFIX)), true);
        if (false === $raw || \strlen($raw) <= \SODIUM_CRYPTO_SECRETBOX_NONCEBYTES) {
            return null;
        }
        $plain = sodium_crypto_secretbox_open(substr($raw, \SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), substr($raw, 0, \SODIUM_CRYPTO_SECRETBOX_NONCEBYTES), $this->key);

        return false === $plain ? null : $plain;
    }

    public function write(string $json): bool
    {
        $dir = \dirname($this->path);
        if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
            return false;
        }
        $lock = @fopen($this->path . '.lock', 'c');
        if (false === $lock || !flock($lock, \LOCK_EX)) {
            return false;
        }
        try {
            $nonce = random_bytes(\SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
            $data = self::PREFIX . base64_encode($nonce . sodium_crypto_secretbox($json, $nonce, $this->key));
            $tmp = $this->path . '.' . bin2hex(random_bytes(6)) . '.tmp';
            if (false === @file_put_contents($tmp, $data)) {
                return false;
            }
            @chmod($tmp, 0600);

            return rename($tmp, $this->path);
        } finally {
            flock($lock, \LOCK_UN);
            fclose($lock);
        }
    }
}
