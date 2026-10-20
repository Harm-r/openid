<?php

declare(strict_types=1);

namespace SimpleSAML\OpenID\Exceptions;

/**
 * The trust store of a certificate path validation could not be set up: a temporary directory or file could not be
 * created or written, or OpenSSL could not load what was written to it. A failure of the caller's environment, not a
 * verdict on the chain, which a caller authenticating a party by its certificate can answer as its own failure
 * rather than as a refused credential. An X509Exception, so that a caller which does not tell the two apart catches
 * it as before.
 *
 * @see \SimpleSAML\OpenID\X509\CertificatePathValidator::validate()
 */
class X509TrustStoreException extends X509Exception
{
}
