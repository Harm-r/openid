<?php

declare(strict_types=1);

namespace SimpleSAML\OpenID\Codebooks;

enum JwtTypesEnum: string
{
    // JSON Web Token (JWT) Profile for OAuth 2.0 Access Tokens, RFC 9068 section 2.1.
    case AtJwt = 'at+jwt';

    case DcSdJwt = 'dc+sd-jwt';

    // OAuth 2.0 Demonstrating Proof of Possession (DPoP), RFC 9449 section 4.2.
    case DpopJwt = 'dpop+jwt';

    case EntityStatementJwt = 'entity-statement+jwt';

    case ExampleSdJwt = 'example+sd-jwt';

    case JwkSetJwt = 'jwk-set+jwt';

    case Jwt = 'JWT';

    // OpenID4VCI 1.0 Appendix D.1.
    case KeyAttestationJwt = 'key-attestation+jwt';

    case LogoutJwt = 'logout+jwt';

    // draft-ietf-oauth-attestation-based-client-auth-07 section 5.1.
    case OAuthClientAttestationJwt = 'oauth-client-attestation+jwt';

    // draft-ietf-oauth-attestation-based-client-auth-07 section 5.2.
    case OAuthClientAttestationPopJwt = 'oauth-client-attestation-pop+jwt';

    case OpenId4VciProofJwt = 'openid4vci-proof+jwt';

    case StatusListJwt = 'statuslist+jwt';

    case TrustMarkJwt = 'trust-mark+jwt';

    case TrustMarkDelegationJwt = 'trust-mark-delegation+jwt';

    case TrustMarkStatusResponseJwt = 'trust-mark-status-response+jwt';

    case VcSdJwt = 'vc+sd-jwt';
}
