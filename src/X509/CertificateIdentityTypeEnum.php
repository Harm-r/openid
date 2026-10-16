<?php

declare(strict_types=1);

namespace SimpleSAML\OpenID\X509;

/**
 * The kinds of name by which a certificate can be held to identify a given entity, see
 * Certificate::hasIdentity().
 */
enum CertificateIdentityTypeEnum: string
{
    // A uniformResourceIdentifier in the subject alternative name extension, RFC 5280 section 4.2.1.6.
    case SubjectAlternativeNameUri = 'san_uri';

    // A dNSName in the subject alternative name extension, RFC 5280 section 4.2.1.6.
    case SubjectAlternativeNameDnsName = 'san_dns';

    // The subject distinguished name, RFC 5280 section 4.1.2.6, written as RFC 4514 has it.
    case SubjectDistinguishedName = 'subject_dn';
}
