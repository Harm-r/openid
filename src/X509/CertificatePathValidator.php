<?php

declare(strict_types=1);

namespace SimpleSAML\OpenID\X509;

use SimpleSAML\OpenID\Exceptions\X509Exception;
use SimpleSAML\OpenID\Exceptions\X509TrustStoreException;

/**
 * Validates a certificate chain, such as one an "x5c" JOSE header parameter carries, against a set of trust
 * anchors: RFC 7515 section 4.1.6 has "The recipient MUST validate the certificate chain according to RFC 5280
 * [RFC5280] and consider the certificate or certificate chain to be invalid if any validation failure occurs."
 *
 * The path validation of RFC 5280 section 6 is OpenSSL's (signatures, validity periods, basic constraints, path
 * lengths, key usage of the CAs, critical extensions it does not process), through openssl_x509_checkpurpose().
 * That function takes its trust store as files and directories, and falls back to OpenSSL's default CA file
 * for as long as it was given no file it could load, and to OpenSSL's default CA directory for as long as it was
 * given no directory: it would then trust whatever the system trusts. So every validation gets a trust store of
 * its own, in a directory of its own which only this process's user may enter: the trust anchor written to a
 * file, and an empty directory, all removed again when the validation ends. A trust store which can not be set up
 * is an X509TrustStoreException, thrown as soon as it happens: the temporary directory not writable or full, or a
 * warning while OpenSSL loads the files, which is how PHP reports a file it could not load. A failure of the
 * environment rather than a verdict on the chain, which a caller can tell from one.
 *
 * PHP passes OpenSSL no verification flags, so X509_V_FLAG_PARTIAL_CHAIN, which would let a certificate that is
 * not self-signed act as a trust anchor, is out of reach: a trust anchor has to be a self-signed CA certificate.
 *
 * Before OpenSSL sees the chain, it is held to what RFC 5280 leaves to the caller and HAIP 1.0 adds:
 * - no certificate in it is self-issued or signed with its own key: HAIP 1.0 has the signing certificate not
 *   self-signed, and the trust anchor left out of "x5c" (sections 4.4.1, 4.5.1, 6.1 and 6.1.1);
 * - no certificate in it is a trust anchor, or holds a trust anchor's key;
 * - the leaf's key may be used for digital signatures (RFC 5280 section 4.2.1.3), which OpenSSL leaves to the
 *   purpose it is asked to check, and there is no purpose for a JWS;
 * - no certificate in it verifies with the key of a certificate further up than its issuer, or (but for the
 *   last) with the key of a trust anchor, so that OpenSSL can not build a shorter path out of some of them;
 * - the chain is in the order RFC 7515 section 4.1.6 gives it, each certificate issued by the next and the last
 *   one by a trust anchor, with nothing else in it.
 *
 * OpenSSL is then given the chain's intermediates and one trust anchor at a time: each of those which issued the
 * chain's last certificate, until one validates it. So the returned path is exactly the path OpenSSL validated,
 * the certificate which issued the leaf and the trust anchor included, even where two trust anchors share a name
 * and a key (a renewed root beside the one it renews) and differ in what OpenSSL checks, such as the validity
 * period.
 *
 * Revocation is not checked.
 *
 * @see \SimpleSAML\Test\OpenID\X509\CertificatePathValidatorTest
 */
class CertificatePathValidator
{
    /**
     * @param ?string $temporaryDirectory Where the trust store of a validation is written, in a directory of its
     * own; the system's temporary directory when null.
     */
    public function __construct(
        protected readonly ?string $temporaryDirectory = null,
    ) {
    }


    /**
     * Enforces that each certificate can be a trust anchor: a self-signed CA certificate. For a caller to check
     * its configured trust anchors with when it loads them; validate() checks them again.
     *
     * @param array<\SimpleSAML\OpenID\X509\Certificate> $trustAnchors
     * @throws \SimpleSAML\OpenID\Exceptions\X509Exception
     */
    public function enforceTrustAnchors(array $trustAnchors): void
    {
        if ($trustAnchors === []) {
            throw new X509Exception('No trust anchors.');
        }

        foreach ($trustAnchors as $index => $trustAnchor) {
            if (!$trustAnchor->isSelfSigned()) {
                throw new X509Exception(
                    sprintf(
                        'Trust anchor %s (%s) is not a self-signed certificate.',
                        (string)$index,
                        $trustAnchor->getSubjectDn(),
                    ),
                );
            }

            if (!$trustAnchor->isCertificateAuthority()) {
                throw new X509Exception(
                    sprintf(
                        'Trust anchor %s (%s) is not a CA certificate.',
                        (string)$index,
                        $trustAnchor->getSubjectDn(),
                    ),
                );
            }
        }
    }


    /**
     * Validates the chain against the trust anchors, and returns the validated path: the chain's certificates
     * followed by the trust anchor OpenSSL validated it with.
     *
     * @param array<\SimpleSAML\OpenID\X509\Certificate> $trustAnchors
     * @throws \SimpleSAML\OpenID\Exceptions\X509TrustStoreException When the trust store of the validation can
     * not be set up. Not a verdict on the chain.
     * @throws \SimpleSAML\OpenID\Exceptions\X509Exception When the chain or the trust anchors are refused.
     */
    public function validate(CertificateChain $chain, array $trustAnchors): CertificateChain
    {
        $this->enforceTrustAnchors($trustAnchors);

        $certificates = $chain->getCertificates();

        foreach ($certificates as $index => $certificate) {
            if ($certificate->isSelfIssued() || $certificate->isSignedBy($certificate)) {
                throw new X509Exception(
                    sprintf(
                        'Certificate %d of the chain (%s) is self-issued or self-signed.',
                        $index,
                        $certificate->getSubjectDn(),
                    ),
                );
            }

            foreach ($trustAnchors as $trustAnchor) {
                if ($certificate->equals($trustAnchor) || $certificate->hasSamePublicKeyAs($trustAnchor)) {
                    throw new X509Exception(
                        sprintf(
                            'Certificate %d of the chain (%s) is a trust anchor, or holds the key of one.',
                            $index,
                            $certificate->getSubjectDn(),
                        ),
                    );
                }
            }
        }

        // OpenSSL builds its own path out of the chain's certificates and the trust anchor. It can only leave a
        // certificate out where one further up verifies the signature of the one below it as well: an expired
        // intermediate in the chain, say, and a valid one of the same name and key further up, or a trust anchor
        // holding an intermediate's key. Checked on the signatures themselves, not on how the keys are encoded, which
        // can differ for the same key (a compressed and an uncompressed elliptic curve point).
        foreach ($certificates as $index => $certificate) {
            foreach (array_slice($certificates, $index + 2, null, true) as $laterIndex => $laterCertificate) {
                if ($certificate->isSignedBy($laterCertificate)) {
                    throw new X509Exception(
                        sprintf(
                            'Certificate %d of the chain is signed with the key of certificate %d as well as with ' .
                            'that of its issuer.',
                            $index,
                            $laterIndex,
                        ),
                    );
                }
            }

            if ($index === count($certificates) - 1) {
                continue;
            }

            foreach ($trustAnchors as $trustAnchor) {
                if ($certificate->isSignedBy($trustAnchor)) {
                    throw new X509Exception(
                        sprintf(
                            'Certificate %d of the chain is signed with the key of a trust anchor (%s) as well as ' .
                            'with that of its issuer.',
                            $index,
                            $trustAnchor->getSubjectDn(),
                        ),
                    );
                }
            }
        }

        if (!$chain->getLeaf()->allowsDigitalSignature()) {
            throw new X509Exception('The leaf certificate does not allow its key to be used for digital signatures.');
        }

        for ($index = 0; $index < count($certificates) - 1; ++$index) {
            if (!$certificates[$index]->isIssuedBy($certificates[$index + 1])) {
                throw new X509Exception(
                    sprintf(
                        'Certificate %d of the chain (%s) is not issued by certificate %d (%s).',
                        $index,
                        $certificates[$index]->getSubjectDn(),
                        $index + 1,
                        $certificates[$index + 1]->getSubjectDn(),
                    ),
                );
            }
        }

        $issuingTrustAnchors = array_values(array_filter(
            $trustAnchors,
            static fn(Certificate $trustAnchor): bool => $chain->getLast()->isIssuedBy($trustAnchor),
        ));

        if ($issuingTrustAnchors === []) {
            throw new X509Exception(
                sprintf(
                    'The last certificate of the chain (%s) is not issued by any of the trust anchors.',
                    $chain->getLast()->getSubjectDn(),
                ),
            );
        }

        $failures = [];

        foreach ($issuingTrustAnchors as $issuingTrustAnchor) {
            try {
                $this->validateWithOpenSsl($certificates, $issuingTrustAnchor);

                return new CertificateChain(...[...$certificates, $issuingTrustAnchor]);
            } catch (X509TrustStoreException $x509TrustStoreException) {
                // Not a verdict on the chain with this trust anchor, nor would the next one fare better.
                throw $x509TrustStoreException;
            } catch (X509Exception $x509Exception) {
                $failures[] = $x509Exception;
            }
        }

        if (count($failures) === 1) {
            throw $failures[0];
        }

        throw new X509Exception(
            sprintf(
                'The certificate chain failed path validation with each of the %d trust anchors which issued its ' .
                'last certificate: %s',
                count($failures),
                implode(
                    ' | ',
                    array_map(static fn(X509Exception $failure): string => $failure->getMessage(), $failures),
                ),
            ),
        );
    }


    /**
     * @param non-empty-list<\SimpleSAML\OpenID\X509\Certificate> $certificates
     * @throws \SimpleSAML\OpenID\Exceptions\X509TrustStoreException
     * @throws \SimpleSAML\OpenID\Exceptions\X509Exception
     */
    protected function validateWithOpenSsl(array $certificates, Certificate $trustAnchor): void
    {
        $directory = rtrim($this->temporaryDirectory ?? sys_get_temp_dir(), '/\\');
        $workDirectory = null;
        $emptyDirectory = null;
        $files = [];
        $warnings = [];
        $callWarnings = [];
        $result = false;
        $openSslErrors = [];

        set_error_handler(static function (int $errno, string $message) use (&$warnings): bool {
            $warnings[] = $message;
            return true;
        });

        try {
            // A directory only this process's user may enter, so that nobody else can replace a file in it between
            // its writing and OpenSSL's reading, whatever the umask makes of the files' own permissions.
            $workDirectory = $this->createPrivateDirectory($directory);

            $trustAnchorFile = $files[] = $this->createTemporaryFile($workDirectory, $trustAnchor->getPem());

            $emptyDirectory = $this->createPrivateDirectory($workDirectory);

            $intermediates = array_slice($certificates, 1);
            $intermediatesFile = $intermediates === [] ? null : $files[] = $this->createTemporaryFile(
                $workDirectory,
                implode('', array_map(static fn(Certificate $ca): string => $ca->getPem(), $intermediates)),
            );

            $this->takeOpenSslErrors();

            $result = openssl_x509_checkpurpose(
                $certificates[0]->getOpenSslCertificate(),
                X509_PURPOSE_ANY,
                [$trustAnchorFile, $emptyDirectory],
                $intermediatesFile,
            );

            $openSslErrors = $this->takeOpenSslErrors();
            $callWarnings = $warnings;
        } finally {
            foreach ($files as $file) {
                unlink($file);
            }

            if (is_string($emptyDirectory)) {
                rmdir($emptyDirectory);
            }

            if (is_string($workDirectory)) {
                rmdir($workDirectory);
            }

            restore_error_handler();
        }

        if ($callWarnings !== []) {
            throw new X509TrustStoreException(
                'Unable to set up the trust store for path validation: ' . implode('; ', $callWarnings),
            );
        }

        if ($result === true) {
            return;
        }

        $now = time();
        $outsideValidity = [];

        foreach ([...$certificates, $trustAnchor] as $index => $certificate) {
            if (!$certificate->isValidAt($now)) {
                $outsideValidity[] = sprintf('%d (%s)', $index, $certificate->getSubjectDn());
            }
        }

        throw new X509Exception(
            'The certificate chain failed path validation' .
            ($openSslErrors === [] ? '' : ': ' . $openSslErrors[0]) .
            ($outsideValidity === [] ? '.' : '; outside the validity period: ' . implode(', ', $outsideValidity) . '.'),
        );
    }


    /**
     * A file of a name no other file has, created by this call, readable and writable by this process's user
     * only, and holding the given contents.
     *
     * @throws \SimpleSAML\OpenID\Exceptions\X509TrustStoreException
     */
    protected function createTemporaryFile(string $directory, string $contents): string
    {
        $path = $directory . DIRECTORY_SEPARATOR . 'openid-x509-' . bin2hex(random_bytes(16)) . '.pem';

        // Mode "x" creates the file, and fails if one of that name exists already.
        $handle = fopen($path, 'x');

        if ($handle === false) {
            throw new X509TrustStoreException(sprintf('Unable to create a temporary file in %s.', $directory));
        }

        $isPrivate = chmod($path, 0600);
        $written = fwrite($handle, $contents);
        fclose($handle);

        if (!$isPrivate || $written !== strlen($contents)) {
            unlink($path);
            throw new X509TrustStoreException(sprintf('Unable to write a temporary file in %s.', $directory));
        }

        return $path;
    }


    /**
     * A directory of a name nothing else has, created by this call, so empty, and which only this process's user
     * may enter.
     *
     * @throws \SimpleSAML\OpenID\Exceptions\X509TrustStoreException
     */
    protected function createPrivateDirectory(string $directory): string
    {
        $path = $directory . DIRECTORY_SEPARATOR . 'openid-x509-' . bin2hex(random_bytes(16));

        // Fails if anything of that name exists already. The umask can only take permissions away from 0700.
        if (!mkdir($path, 0700)) {
            throw new X509TrustStoreException(sprintf('Unable to create a temporary directory in %s.', $directory));
        }

        return $path;
    }


    /**
     * Empties OpenSSL's error queue, and returns what it held, oldest first.
     *
     * @return list<string>
     */
    protected function takeOpenSslErrors(): array
    {
        $errors = [];

        while (is_string($error = openssl_error_string())) {
            $errors[] = $error;
        }

        return $errors;
    }
}
