<?php

declare(strict_types=1);

namespace SimpleSAML\OpenID;

use DateInterval;
use SimpleSAML\OpenID\Algorithms\AlgorithmManagerDecorator;
use SimpleSAML\OpenID\Decorators\DateIntervalDecorator;
use SimpleSAML\OpenID\Factories\AlgorithmManagerDecoratorFactory;
use SimpleSAML\OpenID\Factories\ClaimFactory;
use SimpleSAML\OpenID\Factories\DateIntervalDecoratorFactory;
use SimpleSAML\OpenID\Factories\JwsSerializerManagerDecoratorFactory;
use SimpleSAML\OpenID\Jwks\Factories\JwksDecoratorFactory;
use SimpleSAML\OpenID\Jws\Factories\JwsDecoratorBuilderFactory;
use SimpleSAML\OpenID\Jws\Factories\JwsVerifierDecoratorFactory;
use SimpleSAML\OpenID\Jws\JwsDecoratorBuilder;
use SimpleSAML\OpenID\Jws\JwsVerifierDecorator;
use SimpleSAML\OpenID\OAuth2\Factories\ClientAttestationFactory;
use SimpleSAML\OpenID\OAuth2\Factories\ClientAttestationPopFactory;
use SimpleSAML\OpenID\OAuth2\Factories\DpopProofFactory;
use SimpleSAML\OpenID\OAuth2\Factories\JwtAccessTokenFactory;
use SimpleSAML\OpenID\Serializers\JwsSerializerManagerDecorator;

/**
 * Entry point for the OAuth 2.0 tools: the JWT access token profile of RFC 9068, the DPoP proofs of RFC 9449, and
 * the Client Attestation and Client Attestation PoP JWTs of OAuth 2.0 Attestation-Based Client Authentication
 * (draft-ietf-oauth-attestation-based-client-auth-07).
 *
 * @see \SimpleSAML\Test\OpenID\OAuth2Test
 */
class OAuth2
{
    protected ?DateIntervalDecoratorFactory $dateIntervalDecoratorFactory = null;

    protected ?JwtAccessTokenFactory $jwtAccessTokenFactory = null;

    protected ?DpopProofFactory $dpopProofFactory = null;

    protected ?ClientAttestationFactory $clientAttestationFactory = null;

    protected ?ClientAttestationPopFactory $clientAttestationPopFactory = null;

    protected ?JwsSerializerManagerDecorator $jwsSerializerManagerDecorator = null;

    protected ?JwsSerializerManagerDecoratorFactory $jwsSerializerManagerDecoratorFactory = null;

    protected ?JwsDecoratorBuilderFactory $jwsDecoratorBuilderFactory = null;

    protected ?AlgorithmManagerDecoratorFactory $algorithmManagerDecoratorFactory = null;

    protected ?AlgorithmManagerDecorator $algorithmManagerDecorator = null;

    protected ?Helpers $helpers = null;

    protected ?JwsVerifierDecoratorFactory $jwsVerifierDecoratorFactory = null;

    protected ?JwsVerifierDecorator $jwsVerifierDecorator  = null;

    protected ?JwksDecoratorFactory $jwksDecoratorFactory = null;

    protected DateIntervalDecorator $timestampValidationLeewayDecorator;

    protected ?ClaimFactory $claimFactory = null;

    protected ?JwsDecoratorBuilder $jwsDecoratorBuilder = null;


    public function __construct(
        protected readonly SupportedSerializers $supportedSerializers = new SupportedSerializers(),
        protected readonly SupportedAlgorithms $supportedAlgorithms = new SupportedAlgorithms(),
        DateInterval $timestampValidationLeeway = new DateInterval('PT1M'),
    ) {
        $this->timestampValidationLeewayDecorator = $this->dateIntervalDecoratorFactory()
        ->build($timestampValidationLeeway);
    }


    public function dateIntervalDecoratorFactory(): DateIntervalDecoratorFactory
    {
        return $this->dateIntervalDecoratorFactory ??= new DateIntervalDecoratorFactory();
    }


    public function jwsSerializerManagerDecoratorFactory(): JwsSerializerManagerDecoratorFactory
    {
        return $this->jwsSerializerManagerDecoratorFactory ??= new JwsSerializerManagerDecoratorFactory();
    }


    public function supportedSerializers(): SupportedSerializers
    {
        return $this->supportedSerializers;
    }


    public function supportedAlgorithms(): SupportedAlgorithms
    {
        return $this->supportedAlgorithms;
    }


    public function jwsDecoratorBuilderFactory(): JwsDecoratorBuilderFactory
    {
        return $this->jwsDecoratorBuilderFactory ??= new JwsDecoratorBuilderFactory();
    }


    public function jwsSerializerManagerDecorator(): JwsSerializerManagerDecorator
    {
        return $this->jwsSerializerManagerDecorator ??= $this->jwsSerializerManagerDecoratorFactory()
            ->build($this->supportedSerializers);
    }


    public function algorithmManagerDecoratorFactory(): AlgorithmManagerDecoratorFactory
    {
        return $this->algorithmManagerDecoratorFactory ??= new AlgorithmManagerDecoratorFactory();
    }


    public function algorithmManagerDecorator(): AlgorithmManagerDecorator
    {
        return $this->algorithmManagerDecorator ??= $this->algorithmManagerDecoratorFactory()
            ->build($this->supportedAlgorithms);
    }


    public function helpers(): Helpers
    {
        return $this->helpers ??= new Helpers();
    }


    public function jwsDecoratorBuilder(): JwsDecoratorBuilder
    {
        return $this->jwsDecoratorBuilder ??= $this->jwsDecoratorBuilderFactory()->build(
            $this->jwsSerializerManagerDecorator(),
            $this->algorithmManagerDecorator(),
            $this->helpers(),
        );
    }


    public function jwsVerifierDecoratorFactory(): JwsVerifierDecoratorFactory
    {
        return $this->jwsVerifierDecoratorFactory ??= new JwsVerifierDecoratorFactory();
    }


    public function jwsVerifierDecorator(): JwsVerifierDecorator
    {
        return $this->jwsVerifierDecorator ??= $this->jwsVerifierDecoratorFactory()->build(
            $this->algorithmManagerDecorator(),
        );
    }


    public function jwksDecoratorFactory(): JwksDecoratorFactory
    {
        return $this->jwksDecoratorFactory ??= new JwksDecoratorFactory();
    }


    public function timestampValidationLeewayDecorator(): DateIntervalDecorator
    {
        return $this->timestampValidationLeewayDecorator;
    }


    public function claimFactory(): ClaimFactory
    {
        return $this->claimFactory ??= new ClaimFactory(
            $this->helpers(),
        );
    }


    public function jwtAccessTokenFactory(): JwtAccessTokenFactory
    {
        return $this->jwtAccessTokenFactory ??= new JwtAccessTokenFactory(
            $this->jwsDecoratorBuilder(),
            $this->jwsVerifierDecorator(),
            $this->jwksDecoratorFactory(),
            $this->jwsSerializerManagerDecorator(),
            $this->timestampValidationLeewayDecorator(),
            $this->helpers(),
            $this->claimFactory(),
        );
    }


    /**
     * The factory for DPoP proofs. Their timestamps are held against the leeway given here when there is one,
     * rather than the one this instance was built with: how far into the future a proof's "iat" may lie is a
     * choice of its own (RFC 9449 section 11.1 has a server "MAY accept DPoP proofs that carry an iat time in the
     * reasonably near future"), which a deployment may want fixed whatever leeway its other tokens get. Without
     * one, the factory is built once and kept, as the others are.
     */
    public function dpopProofFactory(?DateInterval $timestampValidationLeeway = null): DpopProofFactory
    {
        if (is_null($timestampValidationLeeway)) {
            return $this->dpopProofFactory ??= $this->buildDpopProofFactory(
                $this->timestampValidationLeewayDecorator(),
            );
        }

        return $this->buildDpopProofFactory(
            $this->dateIntervalDecoratorFactory()->build($timestampValidationLeeway),
        );
    }


    protected function buildDpopProofFactory(DateIntervalDecorator $timestampValidationLeeway): DpopProofFactory
    {
        return new DpopProofFactory(
            $this->jwsDecoratorBuilder(),
            $this->jwsVerifierDecorator(),
            $this->jwksDecoratorFactory(),
            $this->jwsSerializerManagerDecorator(),
            $timestampValidationLeeway,
            $this->helpers(),
            $this->claimFactory(),
        );
    }


    /**
     * The factory for Client Attestations. Their timestamps are held against the leeway given here when there is
     * one, rather than the one this instance was built with: the clock skew a server allows for a client
     * attestation (section 5.1 has the server reject an expired one "subject to allowable clock skew between
     * systems") is a choice of its own, as it is for DPoP proofs. Without one, the factory is built once and kept.
     */
    public function clientAttestationFactory(?DateInterval $timestampValidationLeeway = null): ClientAttestationFactory
    {
        if (is_null($timestampValidationLeeway)) {
            return $this->clientAttestationFactory ??= $this->buildClientAttestationFactory(
                $this->timestampValidationLeewayDecorator(),
            );
        }

        return $this->buildClientAttestationFactory(
            $this->dateIntervalDecoratorFactory()->build($timestampValidationLeeway),
        );
    }


    /**
     * The factory for Client Attestation PoPs, with the leeway handled as clientAttestationFactory() handles it.
     */
    public function clientAttestationPopFactory(
        ?DateInterval $timestampValidationLeeway = null,
    ): ClientAttestationPopFactory {
        if (is_null($timestampValidationLeeway)) {
            return $this->clientAttestationPopFactory ??= $this->buildClientAttestationPopFactory(
                $this->timestampValidationLeewayDecorator(),
            );
        }

        return $this->buildClientAttestationPopFactory(
            $this->dateIntervalDecoratorFactory()->build($timestampValidationLeeway),
        );
    }


    protected function buildClientAttestationFactory(
        DateIntervalDecorator $timestampValidationLeeway,
    ): ClientAttestationFactory {
        return new ClientAttestationFactory(
            $this->jwsDecoratorBuilder(),
            $this->jwsVerifierDecorator(),
            $this->jwksDecoratorFactory(),
            $this->jwsSerializerManagerDecorator(),
            $timestampValidationLeeway,
            $this->helpers(),
            $this->claimFactory(),
        );
    }


    protected function buildClientAttestationPopFactory(
        DateIntervalDecorator $timestampValidationLeeway,
    ): ClientAttestationPopFactory {
        return new ClientAttestationPopFactory(
            $this->jwsDecoratorBuilder(),
            $this->jwsVerifierDecorator(),
            $this->jwksDecoratorFactory(),
            $this->jwsSerializerManagerDecorator(),
            $timestampValidationLeeway,
            $this->helpers(),
            $this->claimFactory(),
        );
    }
}
