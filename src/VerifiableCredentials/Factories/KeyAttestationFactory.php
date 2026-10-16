<?php

declare(strict_types=1);

namespace SimpleSAML\OpenID\VerifiableCredentials\Factories;

use SimpleSAML\OpenID\Algorithms\SignatureAlgorithmEnum;
use SimpleSAML\OpenID\Codebooks\ClaimsEnum;
use SimpleSAML\OpenID\Codebooks\JwtTypesEnum;
use SimpleSAML\OpenID\Jwk\JwkDecorator;
use SimpleSAML\OpenID\Jws\Factories\ParsedJwsFactory;
use SimpleSAML\OpenID\VerifiableCredentials\KeyAttestation;

/**
 * @see \SimpleSAML\Test\OpenID\VerifiableCredentials\Factories\KeyAttestationFactoryTest
 */
class KeyAttestationFactory extends ParsedJwsFactory
{
    /**
     * @throws \SimpleSAML\OpenID\Exceptions\JwsParseException When the token is not a JWS in any supported
     * serialization.
     * @throws \SimpleSAML\OpenID\Exceptions\JwsException When it is one, and fails a check on construction.
     */
    public function fromToken(string $token): KeyAttestation
    {
        return new KeyAttestation(
            $this->jwsDecoratorBuilder->fromToken($token),
            $this->jwsVerifierDecorator,
            $this->jwksDecoratorFactory,
            $this->jwsSerializerManagerDecorator,
            $this->timestampValidationLeeway,
            $this->helpers,
            $this->claimFactory,
        );
    }


    /**
     * Signs a key attestation, as a Wallet Provider or a key storage component does. The "typ" header parameter is
     * written by the factory, whatever the given header carries. The rest is the caller's: "iat" and
     * "attested_keys", and the optional claims, in the payload, and the signer's "x5c" in the header.
     *
     * @param array<non-empty-string,mixed> $payload
     * @param array<non-empty-string,mixed> $header
     * @throws \SimpleSAML\OpenID\Exceptions\JwsException
     */
    public function fromData(
        JwkDecorator $signingKey,
        SignatureAlgorithmEnum $signatureAlgorithm,
        array $payload,
        array $header = [],
    ): KeyAttestation {
        $header[ClaimsEnum::Typ->value] = JwtTypesEnum::KeyAttestationJwt->value;

        return new KeyAttestation(
            $this->jwsDecoratorBuilder->fromData(
                $signingKey,
                $signatureAlgorithm,
                $payload,
                $header,
            ),
            $this->jwsVerifierDecorator,
            $this->jwksDecoratorFactory,
            $this->jwsSerializerManagerDecorator,
            $this->timestampValidationLeeway,
            $this->helpers,
            $this->claimFactory,
        );
    }
}
