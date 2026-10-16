<?php

declare(strict_types=1);

namespace SimpleSAML\Test\OpenID\X509;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\TestCase;
use SimpleSAML\OpenID\Exceptions\X509Exception;
use SimpleSAML\OpenID\Helpers;
use SimpleSAML\OpenID\X509\Certificate;
use SimpleSAML\OpenID\X509\CertificateChain;
use SimpleSAML\OpenID\X509\Factories\CertificateFactory;

#[CoversClass(CertificateChain::class)]
#[UsesClass(Certificate::class)]
#[UsesClass(CertificateFactory::class)]
#[UsesClass(Helpers::class)]
#[UsesClass(Helpers\Base64Url::class)]
final class CertificateChainTest extends TestCase
{
    protected Certificate $root;

    protected Certificate $intermediate;

    protected Certificate $leaf;


    protected function setUp(): void
    {
        $certificateFactory = new CertificateFactory(new Helpers());

        $rootKey = CertificateBuilder::ecKey();
        $intermediateKey = CertificateBuilder::ecKey();

        $this->root = $certificateFactory->fromDer(
            CertificateBuilder::certificate(
                'CN=Root',
                $rootKey,
                'CN=Root',
                $rootKey,
                CertificateBuilder::caExtensions(),
                '-1 hour',
                '+10 days',
            ),
        );
        // The intermediate expires before the leaf does.
        $this->intermediate = $certificateFactory->fromDer(
            CertificateBuilder::certificate(
                'CN=Intermediate',
                $intermediateKey,
                'CN=Root',
                $rootKey,
                CertificateBuilder::caExtensions(),
                '-1 hour',
                '+2 days',
            ),
        );
        $this->leaf = $certificateFactory->fromDer(
            CertificateBuilder::certificate(
                'CN=Leaf',
                CertificateBuilder::ecKey(),
                'CN=Intermediate',
                $intermediateKey,
                CertificateBuilder::leafExtensions(),
                '-1 hour',
                '+5 days',
            ),
        );
    }


    public function testRefusesAnEmptyChain(): void
    {
        $this->expectException(X509Exception::class);
        $this->expectExceptionMessage('A certificate chain needs at least one certificate.');

        new CertificateChain();
    }


    public function testKeepsTheOrderItWasGiven(): void
    {
        $chain = new CertificateChain($this->leaf, $this->intermediate, $this->root);

        $this->assertSame([$this->leaf, $this->intermediate, $this->root], $chain->getCertificates());
        $this->assertSame($this->leaf, $chain->getLeaf());
        $this->assertSame($this->intermediate, $chain->getLeafIssuer());
        $this->assertSame($this->root, $chain->getLast());
        $this->assertCount(3, $chain);
    }


    public function testAChainOfOneCertificateHasNoLeafIssuer(): void
    {
        $chain = new CertificateChain($this->leaf);

        $this->assertNull($chain->getLeafIssuer());
        $this->assertSame($this->leaf, $chain->getLast());
        $this->assertCount(1, $chain);
    }


    public function testTakesTheEarliestExpiryOfAnyCertificate(): void
    {
        $this->assertSame(
            $this->intermediate->getNotAfter(),
            (new CertificateChain($this->leaf, $this->intermediate, $this->root))->getEarliestNotAfter(),
        );
        $this->assertSame($this->leaf->getNotAfter(), (new CertificateChain($this->leaf))->getEarliestNotAfter());
        $this->assertLessThan($this->leaf->getNotAfter(), $this->intermediate->getNotAfter());
    }


    public function testCanGetTheX5cValue(): void
    {
        $this->assertSame(
            [base64_encode($this->leaf->getDer()), base64_encode($this->intermediate->getDer())],
            (new CertificateChain($this->leaf, $this->intermediate))->getX5c(),
        );
    }
}
