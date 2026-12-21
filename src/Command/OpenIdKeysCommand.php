<?php

declare(strict_types=1);

namespace League\Bundle\OAuth2ServerBundle\Command;

use League\Bundle\OAuth2ServerBundle\OpenIdConnect\Jwt;
use League\Bundle\OAuth2ServerBundle\OpenIdConnect\SigningKeys;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

/**
 * The OpenID Connect signing keys: list them, rotate the active key (the old one stays in the JWKS document for the
 * grace period) or remove the keys whose grace period is over. No private key is ever printed.
 *
 * @author 7x <partners@se7enx.com>
 */
#[AsCommand(name: 'league:oauth2-server:openid-keys', description: 'List, rotate or purge the OpenID Connect signing keys.')]
final class OpenIdKeysCommand extends Command
{
    /**
     * @var string
     */
    protected static $defaultName = 'league:oauth2-server:openid-keys';

    private SigningKeys $keys;

    private string $algorithm;

    public function __construct(SigningKeys $keys, string $algorithm)
    {
        parent::__construct();
        $this->keys = $keys;
        $this->algorithm = $algorithm;
    }

    protected function configure(): void
    {
        $this->setDescription('List, rotate or purge the OpenID Connect signing keys.');
        $this->addOption('rotate', null, InputOption::VALUE_NONE, 'Make a new key and retire the active one (it stays published for the grace period).');
        $this->addOption('purge', null, InputOption::VALUE_NONE, 'Remove the keys whose grace period is over.');
        $this->addOption('alg', null, InputOption::VALUE_REQUIRED, 'The algorithm of --rotate: RS256 or ES256 (default: the configured one).');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $alg = strtoupper((string) ($input->getOption('alg') ?? $this->algorithm));
        if (!\in_array($alg, Jwt::algorithms(), true)) {
            $io->error(\sprintf('Unsupported algorithm %s: RS256 or ES256.', $alg));

            return Command::FAILURE;
        }
        try {
            if ($input->getOption('rotate')) {
                $new = $this->keys->rotate($alg);
                $io->success(\sprintf('New %s key %s; the key it replaces stays published for %d seconds.', $alg, $new['kid'], $this->keys->grace()));
            }
            if ($input->getOption('purge')) {
                $io->success(\sprintf('%d expired key(s) removed.', $this->keys->purge()));
            }
        } catch (\RuntimeException $e) {
            $io->error($e->getMessage());

            return Command::FAILURE;
        }
        $rows = [];
        $now = time();
        foreach ($this->keys->keys() as $key) {
            $state = 0 === $key['retired'] ? 'active' : ($key['retired'] + $this->keys->grace() > $now ? 'retired, published' : 'expired');
            $rows[] = [$key['kid'], $key['alg'], date('Y-m-d H:i', $key['created']), $key['retired'] ? date('Y-m-d H:i', $key['retired']) : '', $state];
        }
        $io->table(['kid', 'alg', 'made', 'retired', 'state'], $rows);

        return Command::SUCCESS;
    }
}
