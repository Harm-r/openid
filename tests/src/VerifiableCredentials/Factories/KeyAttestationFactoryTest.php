<?php

declare(strict_types=1);

namespace SimpleSAML\Test\OpenID\VerifiableCredentials\Factories;

use DateInterval;
use Jose\Component\Core\JWK;
use Jose\Component\KeyManagement\JWKFactory;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\TestCase;
use SimpleSAML\OpenID\Algorithms\AlgorithmManagerDecorator;
use SimpleSAML\OpenID\Algorithms\SignatureAlgorithmBag;
use SimpleSAML\OpenID\Algorithms\SignatureAlgorithmEnum;
use SimpleSAML\OpenID\Decorators\DateIntervalDecorator;
use SimpleSAML\OpenID\Exceptions\JwsException;
use SimpleSAML\OpenID\Exceptions\JwsParseException;
use SimpleSAML\OpenID\Factories\AlgorithmManagerDecoratorFactory;
use SimpleSAML\OpenID\Factories\ClaimFactory;
use SimpleSAML\OpenID\Factories\JwsSerializerManagerDecoratorFactory;
use SimpleSAML\OpenID\Helpers;
use SimpleSAML\OpenID\Jwk\JwkDecorator;
use SimpleSAML\OpenID\Jwks\Factories\JwksDecoratorFactory;
use SimpleSAML\OpenID\Jwks\JwksDecorator;
use SimpleSAML\OpenID\Jws\Factories\JwsDecoratorBuilderFactory;
use SimpleSAML\OpenID\Jws\Factories\JwsVerifierDecoratorFactory;
use SimpleSAML\OpenID\Jws\Factories\ParsedJwsFactory;
use SimpleSAML\OpenID\Jws\JwsDecorator;
use SimpleSAML\OpenID\Jws\JwsDecoratorBuilder;
use SimpleSAML\OpenID\Jws\JwsVerifierDecorator;
use SimpleSAML\OpenID\Jws\ParsedJws;
use SimpleSAML\OpenID\Serializers\JwsSerializerBag;
use SimpleSAML\OpenID\Serializers\JwsSerializerEnum;
use SimpleSAML\OpenID\Serializers\JwsSerializerManagerDecorator;
use SimpleSAML\OpenID\SupportedAlgorithms;
use SimpleSAML\OpenID\SupportedSerializers;
use SimpleSAML\OpenID\VerifiableCredentials\Factories\KeyAttestationFactory;
use SimpleSAML\OpenID\VerifiableCredentials\KeyAttestation;

#[CoversClass(KeyAttestationFactory::class)]
#[UsesClass(ParsedJwsFactory::class)]
#[UsesClass(ParsedJws::class)]
#[UsesClass(KeyAttestation::class)]
#[UsesClass(Helpers::class)]
#[UsesClass(Helpers\Base64Url::class)]
#[UsesClass(Helpers\Json::class)]
#[UsesClass(Helpers\Jwk::class)]
#[UsesClass(Helpers\MediaType::class)]
#[UsesClass(Helpers\Type::class)]
#[UsesClass(JwsDecorator::class)]
#[UsesClass(JwkDecorator::class)]
#[UsesClass(JwksDecorator::class)]
#[UsesClass(JwksDecoratorFactory::class)]
#[UsesClass(SignatureAlgorithmEnum::class)]
#[UsesClass(SignatureAlgorithmBag::class)]
#[UsesClass(AlgorithmManagerDecorator::class)]
#[UsesClass(AlgorithmManagerDecoratorFactory::class)]
#[UsesClass(DateIntervalDecorator::class)]
#[UsesClass(ClaimFactory::class)]
#[UsesClass(JwsSerializerManagerDecoratorFactory::class)]
#[UsesClass(JwsSerializerManagerDecorator::class)]
#[UsesClass(JwsSerializerBag::class)]
#[UsesClass(JwsSerializerEnum::class)]
#[UsesClass(JwsDecoratorBuilderFactory::class)]
#[UsesClass(JwsDecoratorBuilder::class)]
#[UsesClass(JwsVerifierDecoratorFactory::class)]
#[UsesClass(JwsVerifierDecorator::class)]
#[UsesClass(SupportedAlgorithms::class)]
#[UsesClass(SupportedSerializers::class)]
final class KeyAttestationFactoryTest extends TestCase
{
    protected Helpers $helpers;

    protected JWK $attestedKey;

    /** @var array<string,mixed> */
    protected array $samplePayload;


    protected function setUp(): void
    {
        $this->helpers = new Helpers();

        $this->attestedKey = JWKFactory::createECKey('P-256');

        // The claims of OpenID4VCI 1.0 Appendix D.1.
        $this->samplePayload = [
            'iss' => 'https://wallet-provider.example',
            'iat' => time(),
            'exp' => time() + 3600,
            'key_storage' => ['iso_18045_moderate'],
            'user_authentication' => ['iso_18045_moderate'],
            'attested_keys' => [$this->helpers->jwk()->getRequiredMembers($this->attestedKey->toPublic()->all())],
        ];
    }


    protected function jwsDecoratorBuilder(SignatureAlgorithmEnum ...$algorithms): JwsDecoratorBuilder
    {
        return (new JwsDecoratorBuilderFactory())->build(
            (new JwsSerializerManagerDecoratorFactory())->build(new SupportedSerializers()),
            (new AlgorithmManagerDecoratorFactory())->build(
                new SupportedAlgorithms(new SignatureAlgorithmBag(...$algorithms)),
            ),
            $this->helpers,
        );
    }


    protected function sut(
        string $leeway = 'PT1M',
        SignatureAlgorithmEnum ...$algorithms,
    ): KeyAttestationFactory {
        $algorithms = $algorithms === [] ? [
            SignatureAlgorithmEnum::ES256,
            SignatureAlgorithmEnum::ES384,
            SignatureAlgorithmEnum::PS256,
            SignatureAlgorithmEnum::RS256,
            SignatureAlgorithmEnum::EdDSA,
        ] : $algorithms;

        $jwsSerializerManagerDecorator = (new JwsSerializerManagerDecoratorFactory())
            ->build(new SupportedSerializers());
        $algorithmManagerDecorator = (new AlgorithmManagerDecoratorFactory())->build(
            new SupportedAlgorithms(new SignatureAlgorithmBag(...$algorithms)),
        );

        return new KeyAttestationFactory(
            $this->jwsDecoratorBuilder(...$algorithms),
            (new JwsVerifierDecoratorFactory())->build($algorithmManagerDecorator),
            new JwksDecoratorFactory(),
            $jwsSerializerManagerDecorator,
            new DateIntervalDecorator(new DateInterval($leeway)),
            $this->helpers,
            new ClaimFactory($this->helpers),
        );
    }


    public function testCanCreateInstance(): void
    {
        $this->assertInstanceOf(KeyAttestationFactory::class, $this->sut());
    }


    /**
     * @return \Iterator<
     *     string,
     *     array{\Closure(): \Jose\Component\Core\JWK, \SimpleSAML\OpenID\Algorithms\SignatureAlgorithmEnum}
     * >
     */
    public static function signingKeyProvider(): \Iterator
    {
        yield 'ES256 with P-256' => [
            static fn(): JWK => JWKFactory::createECKey('P-256', ['kid' => 'k1', 'use' => 'sig']),
            SignatureAlgorithmEnum::ES256,
        ];
        yield 'ES384 with P-384' => [
            static fn(): JWK => JWKFactory::createECKey('P-384'),
            SignatureAlgorithmEnum::ES384,
        ];
        yield 'PS256 with RSA 2048' => [
            static fn(): JWK => JWKFactory::createRSAKey(2048),
            SignatureAlgorithmEnum::PS256,
        ];
        yield 'EdDSA with Ed25519' => [
            static fn(): JWK => JWKFactory::createOKPKey('Ed25519'),
            SignatureAlgorithmEnum::EdDSA,
        ];
    }


    /**
     * @param \Closure(): \Jose\Component\Core\JWK $signingKey
     */
    #[DataProvider('signingKeyProvider')]
    public function testCanBuildFromDataAndVerifyFromToken(
        \Closure $signingKey,
        SignatureAlgorithmEnum $algorithm,
    ): void {
        $key = $signingKey();
        $sut = $this->sut();

        $keyAttestation = $sut->fromData(
            new JwkDecorator($key),
            $algorithm,
            $this->samplePayload,
            ['kid' => 'wallet-provider-key-1'],
        );

        $this->assertSame('key-attestation+jwt', $keyAttestation->getType());
        $this->assertSame($algorithm->value, $keyAttestation->getAlgorithm());
        $this->assertSame('wallet-provider-key-1', $keyAttestation->getKeyId());
        $keyAttestation->verifyWithKey($key->toPublic()->all());

        $parsed = $sut->fromToken($keyAttestation->getToken());
        $parsed->verifyWithKey($key->toPublic()->all());

        $this->assertSame('https://wallet-provider.example', $parsed->getIssuer());
        $this->assertSame($this->samplePayload['iat'], $parsed->getIssuedAt());
        $this->assertSame($this->samplePayload['exp'], $parsed->getExpirationTime());
        $this->assertSame(['iso_18045_moderate'], $parsed->getKeyStorage());
        $this->assertSame(['iso_18045_moderate'], $parsed->getUserAuthentication());
        $this->assertSame($this->samplePayload['attested_keys'], $parsed->getAttestedKeys());
    }


    public function testCanTellTheAttestedKeyFromTheTokenOnceTheTokenIsParsed(): void
    {
        $sut = $this->sut();

        $keyAttestation = $sut->fromData(
            new JwkDecorator(JWKFactory::createECKey('P-256')),
            SignatureAlgorithmEnum::ES256,
            $this->samplePayload,
        );

        $parsed = $sut->fromToken($keyAttestation->getToken());

        $this->assertTrue($keyAttestation->hasAttestedKey($this->attestedKey->toPublic()->all()));
        $this->assertTrue($parsed->hasAttestedKey($this->attestedKey->toPublic()->all()));
        $this->assertFalse($parsed->hasAttestedKey(JWKFactory::createECKey('P-256')->toPublic()->all()));
        $this->assertFalse($parsed->hasAttestedKey($this->attestedKey->all()));
    }


    public function testCanAttestSeveralKeysOfDifferentTypes(): void
    {
        $keys = [
            JWKFactory::createECKey('P-256'),
            JWKFactory::createRSAKey(2048),
            JWKFactory::createOKPKey('Ed25519'),
        ];
        $this->samplePayload['attested_keys'] = array_map(
            fn(JWK $key): array => $this->helpers->jwk()->getRequiredMembers($key->toPublic()->all()),
            $keys,
        );

        $sut = $this->sut();

        $keyAttestation = $sut->fromData(
            new JwkDecorator(JWKFactory::createECKey('P-256')),
            SignatureAlgorithmEnum::ES256,
            $this->samplePayload,
        );
        $parsed = $sut->fromToken($keyAttestation->getToken());

        foreach ($keys as $key) {
            $this->assertTrue($parsed->hasAttestedKey($key->toPublic()->all()));
        }

        $this->assertFalse($parsed->hasAttestedKey($this->attestedKey->toPublic()->all()));
    }


    public function testTheTypeHeaderCanNotBeOverridden(): void
    {
        $sut = $this->sut();

        $keyAttestation = $sut->fromData(
            new JwkDecorator(JWKFactory::createECKey('P-256')),
            SignatureAlgorithmEnum::ES256,
            $this->samplePayload,
            ['typ' => 'JWT', 'kid' => 'wallet-provider-key-1'],
        );

        $this->assertSame('key-attestation+jwt', $keyAttestation->getType());
        $this->assertSame('wallet-provider-key-1', $keyAttestation->getKeyId());

        $token = $keyAttestation->getToken();
        $header = $this->helpers->json()->decode($this->helpers->base64Url()->decode(explode('.', $token)[0]));

        $this->assertIsArray($header);
        $this->assertSame('key-attestation+jwt', $header['typ']);
        $this->assertSame('key-attestation+jwt', $sut->fromToken($token)->getType());
    }


    public function testCarriesTheCertificateChainOfTheSigner(): void
    {
        $x5c = ['bGVhZi1jZXJ0aWZpY2F0ZQ==', 'Y2EtY2VydGlmaWNhdGU='];
        $sut = $this->sut();

        $keyAttestation = $sut->fromData(
            new JwkDecorator(JWKFactory::createECKey('P-256')),
            SignatureAlgorithmEnum::ES256,
            $this->samplePayload,
            ['x5c' => $x5c],
        );

        $this->assertSame($x5c, $keyAttestation->getX509CertificateChain());
        $this->assertSame($x5c, $sut->fromToken($keyAttestation->getToken())->getX509CertificateChain());
    }


    public function testFromDataRefusesAnIncompletePayload(): void
    {
        unset($this->samplePayload['attested_keys']);

        $this->expectException(JwsException::class);
        $this->expectExceptionMessage('No Attested Keys claim found.');

        $this->sut()->fromData(
            new JwkDecorator(JWKFactory::createECKey('P-256')),
            SignatureAlgorithmEnum::ES256,
            $this->samplePayload,
        );
    }


    public function testFromDataRefusesAPrivateAttestedKey(): void
    {
        $this->samplePayload['attested_keys'] = [$this->attestedKey->all()];

        $this->expectException(JwsException::class);
        $this->expectExceptionMessage('not part of a public EC key (attested_keys)');

        $this->sut()->fromData(
            new JwkDecorator(JWKFactory::createECKey('P-256')),
            SignatureAlgorithmEnum::ES256,
            $this->samplePayload,
        );
    }


    public function testFromDataRefusesAnExpiredAttestation(): void
    {
        $this->samplePayload['exp'] = time() - 3600;

        $this->expectException(JwsException::class);
        $this->expectExceptionMessage('Expiration Time claim');

        $this->sut()->fromData(
            new JwkDecorator(JWKFactory::createECKey('P-256')),
            SignatureAlgorithmEnum::ES256,
            $this->samplePayload,
        );
    }


    public function testRefusesASignatureOfAnotherKeyThanTheSigners(): void
    {
        $keyAttestation = $this->sut()->fromData(
            new JwkDecorator(JWKFactory::createECKey('P-256')),
            SignatureAlgorithmEnum::ES256,
            $this->samplePayload,
        );

        $this->expectException(JwsException::class);
        $this->expectExceptionMessage('Could not verify JWS signature.');

        $keyAttestation->verifyWithKey(JWKFactory::createECKey('P-256')->toPublic()->all());
    }


    public function testRefusesAnAttestationWithATamperedPayload(): void
    {
        $key = JWKFactory::createECKey('P-256');
        $otherKey = JWKFactory::createECKey('P-256');
        $sut = $this->sut();

        $token = $sut->fromData(new JwkDecorator($key), SignatureAlgorithmEnum::ES256, $this->samplePayload)
            ->getToken();

        [$header, , $signature] = explode('.', $token);
        $payload = $this->helpers->base64Url()->encode(
            $this->helpers->json()->encode(
                ['attested_keys' => [$this->helpers->jwk()->getRequiredMembers($otherKey->toPublic()->all())]] +
                $this->samplePayload,
            ),
        );

        $keyAttestation = $sut->fromToken($header . '.' . $payload . '.' . $signature);

        $this->assertTrue($keyAttestation->hasAttestedKey($otherKey->toPublic()->all()));

        $this->expectException(JwsException::class);
        $this->expectExceptionMessage('Could not verify JWS signature.');

        $keyAttestation->verifyWithKey($key->toPublic()->all());
    }


    public function testFromTokenRefusesAJwtOfAnotherType(): void
    {
        $key = JWKFactory::createECKey('P-256');

        $jwsDecorator = $this->jwsDecoratorBuilder(SignatureAlgorithmEnum::ES256)->fromData(
            new JwkDecorator($key),
            SignatureAlgorithmEnum::ES256,
            $this->samplePayload,
            ['typ' => 'JWT'],
        );
        $token = (new JwsSerializerManagerDecoratorFactory())->build(new SupportedSerializers())
            ->serialize(JwsSerializerEnum::Compact->value, $jwsDecorator);

        $this->expectException(JwsException::class);
        $this->expectExceptionMessage('Invalid Type header claim');

        $this->sut()->fromToken($token);
    }


    public function testFromTokenRefusesATokenThatIsNotAJws(): void
    {
        $this->expectException(JwsParseException::class);

        $this->sut()->fromToken('this-is-not-a-jws');
    }


    public function testTheLeewayIsTheFactorys(): void
    {
        $this->samplePayload['iat'] = time() + 30;
        $key = new JwkDecorator(JWKFactory::createECKey('P-256'));

        $this->assertInstanceOf(
            KeyAttestation::class,
            $this->sut('PT1M')->fromData($key, SignatureAlgorithmEnum::ES256, $this->samplePayload),
        );

        $this->expectException(JwsException::class);
        $this->expectExceptionMessage('Issued At claim');

        $this->sut('PT10S')->fromData($key, SignatureAlgorithmEnum::ES256, $this->samplePayload);
    }
}
