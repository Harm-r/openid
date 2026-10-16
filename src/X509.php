<?php

declare(strict_types=1);

namespace SimpleSAML\OpenID;

use SimpleSAML\OpenID\X509\CertificatePathValidator;
use SimpleSAML\OpenID\X509\Factories\CertificateFactory;

/**
 * Entry point for the X.509 tools: reading certificates and chains (from DER, PEM and the "x5c" JOSE header
 * parameter), and validating a chain against trust anchors.
 *
 * @see \SimpleSAML\Test\OpenID\X509Test
 */
class X509
{
    protected ?Helpers $helpers = null;

    protected ?CertificateFactory $certificateFactory = null;

    protected ?CertificatePathValidator $certificatePathValidator = null;


    /**
     * @param ?string $temporaryDirectory Where path validation writes the trust store of each validation; the
     * system's temporary directory when null.
     */
    public function __construct(
        protected readonly ?string $temporaryDirectory = null,
    ) {
    }


    public function helpers(): Helpers
    {
        return $this->helpers ??= new Helpers();
    }


    public function certificateFactory(): CertificateFactory
    {
        return $this->certificateFactory ??= new CertificateFactory($this->helpers());
    }


    public function certificatePathValidator(): CertificatePathValidator
    {
        return $this->certificatePathValidator ??= new CertificatePathValidator($this->temporaryDirectory);
    }
}
