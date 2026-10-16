<?php

declare(strict_types=1);

namespace SimpleSAML\Test\OpenID;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\UsesClass;
use PHPUnit\Framework\TestCase;
use SimpleSAML\OpenID\Helpers;
use SimpleSAML\OpenID\X509;
use SimpleSAML\OpenID\X509\CertificatePathValidator;
use SimpleSAML\OpenID\X509\Factories\CertificateFactory;

#[CoversClass(X509::class)]
#[UsesClass(CertificateFactory::class)]
#[UsesClass(CertificatePathValidator::class)]
#[UsesClass(Helpers::class)]
final class X509Test extends TestCase
{
    public function testGettersReturnCachedInstances(): void
    {
        $x509 = new X509();

        $this->assertInstanceOf(Helpers::class, $x509->helpers());
        $this->assertInstanceOf(CertificateFactory::class, $x509->certificateFactory());
        $this->assertInstanceOf(CertificatePathValidator::class, $x509->certificatePathValidator());

        $this->assertSame($x509->helpers(), $x509->helpers());
        $this->assertSame($x509->certificateFactory(), $x509->certificateFactory());
        $this->assertSame($x509->certificatePathValidator(), $x509->certificatePathValidator());
    }
}
