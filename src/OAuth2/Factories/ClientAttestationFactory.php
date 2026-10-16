<?php

declare(strict_types=1);

namespace SimpleSAML\OpenID\OAuth2\Factories;

use SimpleSAML\OpenID\Algorithms\SignatureAlgorithmEnum;
use SimpleSAML\OpenID\Codebooks\ClaimsEnum;
use SimpleSAML\OpenID\Codebooks\JwtTypesEnum;
use SimpleSAML\OpenID\Jwk\JwkDecorator;
use SimpleSAML\OpenID\Jws\Factories\ParsedJwsFactory;
use SimpleSAML\OpenID\OAuth2\ClientAttestation;

/**
 * @see \SimpleSAML\Test\OpenID\OAuth2\Factories\ClientAttestationFactoryTest
 */
class ClientAttestationFactory extends ParsedJwsFactory
{
    /**
     * @throws \SimpleSAML\OpenID\Exceptions\JwsParseException When the token is not a JWS in any supported
     * serialization.
     * @throws \SimpleSAML\OpenID\Exceptions\JwsException When it is one, and fails a check on construction.
     */
    public function fromToken(string $token): ClientAttestation
    {
        return new ClientAttestation(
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
     * Signs a Client Attestation, as an attester does. The "typ" header parameter is written by the factory,
     * whatever the given header carries. The rest is the caller's: "iss", "sub", "exp" and "cnf" in the payload,
     * and the attester's "x5c" or "kid" in the header.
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
    ): ClientAttestation {
        $header[ClaimsEnum::Typ->value] = JwtTypesEnum::OAuthClientAttestationJwt->value;

        return new ClientAttestation(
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
