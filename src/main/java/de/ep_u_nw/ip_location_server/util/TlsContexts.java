package de.ep_u_nw.ip_location_server.util;

import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.cert.CertificateException;
import java.util.logging.Logger;

import javax.net.ssl.SSLException;

import io.netty.handler.ssl.OpenSsl;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.SslProtocols;
import io.netty.handler.ssl.SslProvider;
import io.netty.handler.ssl.util.SelfSignedCertificate;

/**
 * Server TLS: TLS 1.3 only. Prefers native OpenSSL/BoringSSL so hybrid
 * X25519MLKEM768 is used when the bundled tcnative library supports it.
 */
public final class TlsContexts {
    private static final Logger LOGGER = Logger.getLogger(TlsContexts.class.getSimpleName());
    private static final String SELF_SIGNED_FQDN = "localhost";
    private static final String SELF_SIGNED_ALGORITHM = "EC";
    private static final int SELF_SIGNED_P384_BITS = 384;

    private TlsContexts() {
    }

    public static SslContext forServer(boolean useSsl, String certificateDir)
            throws SSLException, CertificateException, IOException {
        if (!useSsl) {
            LOGGER.warning("Not using SSL!");
            return null;
        }
        if (certificateDir != null) {
            LOGGER.info("Creating TLS 1.3 SslContext from PEM directory...");
            try (InputStream certificateChain = new FileInputStream(certificateDir + "/fullchain.pem");
                    InputStream privateKey = new FileInputStream(certificateDir + "/privkey.pem")) {
                return build(SslContextBuilder.forServer(certificateChain, privateKey));
            }
        }
        LOGGER.warning("Using self-signed TLS certificate (ECDSA P-384)!");
        SelfSignedCertificate selfSigned = new SelfSignedCertificate(SELF_SIGNED_FQDN, SELF_SIGNED_ALGORITHM,
                SELF_SIGNED_P384_BITS);
        return build(SslContextBuilder.forServer(selfSigned.certificate(), selfSigned.privateKey()));
    }

    private static SslContext build(SslContextBuilder builder) throws SSLException {
        builder.protocols(SslProtocols.TLS_v1_3);
        if (OpenSsl.isAvailable()) {
            builder.sslProvider(SslProvider.OPENSSL);
            LOGGER.info("TLS 1.3 with OpenSSL/BoringSSL (X25519MLKEM768 when the native library supports it)");
        } else {
            LOGGER.warning(
                    "OpenSSL/BoringSSL native TLS is unavailable; using JDK TLS 1.3 without hybrid PQC key exchange");
        }
        return builder.build();
    }
}
