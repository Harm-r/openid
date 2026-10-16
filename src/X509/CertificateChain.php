<?php

declare(strict_types=1);

namespace SimpleSAML\OpenID\X509;

use Countable;
use SimpleSAML\OpenID\Exceptions\X509Exception;

/**
 * An ordered list of certificates, leaf first, each one after it the certificate that issued the one before, in
 * the order RFC 7515 section 4.1.6 has for "x5c": "The certificate containing the public key corresponding to
 * the key used to digitally sign the JWS MUST be the first certificate. This MAY be followed by additional
 * certificates, with each subsequent certificate being the one used to certify the previous one."
 *
 * The order is what the certificates were given in: a chain loaded from "x5c" or from a PEM file is only a claim
 * until CertificatePathValidator::validate() checks it, and what that returns is the validated path, from the
 * leaf to the trust anchor.
 *
 * @see \SimpleSAML\Test\OpenID\X509\CertificateChainTest
 */
class CertificateChain implements Countable
{
    /**
     * @var non-empty-list<\SimpleSAML\OpenID\X509\Certificate>
     */
    protected readonly array $certificates;


    /**
     * @throws \SimpleSAML\OpenID\Exceptions\X509Exception
     */
    public function __construct(Certificate ...$certificates)
    {
        if ($certificates === []) {
            throw new X509Exception('A certificate chain needs at least one certificate.');
        }

        $this->certificates = array_values($certificates);
    }


    /**
     * @return non-empty-list<\SimpleSAML\OpenID\X509\Certificate>
     */
    public function getCertificates(): array
    {
        return $this->certificates;
    }


    /**
     * The certificate holding the key: the first.
     */
    public function getLeaf(): Certificate
    {
        return $this->certificates[0];
    }


    /**
     * The certificate after the leaf, which in a validated path is the one that issued it; null for a chain of
     * one certificate.
     */
    public function getLeafIssuer(): ?Certificate
    {
        return $this->certificates[1] ?? null;
    }


    /**
     * The last certificate: in a validated path, the trust anchor.
     */
    public function getLast(): Certificate
    {
        return $this->certificates[count($this->certificates) - 1];
    }


    /**
     * The earliest end of a validity period among the certificates, as a Unix timestamp: the moment the chain
     * stops validating, whichever certificate it is that expires first.
     *
     * @throws \SimpleSAML\OpenID\Exceptions\X509Exception
     */
    public function getEarliestNotAfter(): int
    {
        return min(array_map(
            static fn(Certificate $certificate): int => $certificate->getNotAfter(),
            $this->certificates,
        ));
    }


    /**
     * The certificates as the value of an "x5c" JOSE header parameter.
     *
     * @return non-empty-list<non-empty-string>
     */
    public function getX5c(): array
    {
        return array_map(
            static fn(Certificate $certificate): string => $certificate->getX5cValue(),
            $this->certificates,
        );
    }


    public function count(): int
    {
        return count($this->certificates);
    }
}
