package de.ep_u_nw.ip_location_server.util;

import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.cert.CertificateException;
import java.util.logging.Logger;

import javax.net.ssl.SSLException;

import io.grpc.netty.GrpcSslContexts;
import io.netty.handler.ssl.OpenSslContextOption;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.SslProtocols;
import io.netty.handler.ssl.SslProvider;
import io.netty.handler.ssl.util.SelfSignedCertificate;
public final class TlsContexts {
    private static final Logger LOGGER = Logger.getLogger(TlsContexts.class.getSimpleName());
    private static final String SELF_SIGNED_FQDN = "localhost";
    private static final String SELF_SIGNED_ALGORITHM = "EC";
    private static final int SELF_SIGNED_P384_BITS = 384;

    private TlsContexts() {
    }

    public static SslContext forHttpServer(boolean useSsl, String certificateDir)
            throws CertificateException, IOException {
        return forServer(useSsl, certificateDir, false);
    }

    public static SslContext forGrpcServer(boolean useSsl, String certificateDir)
            throws CertificateException, IOException {
        return forServer(useSsl, certificateDir, true);
    }

    private static SslContext forServer(boolean useSsl, String certificateDir, boolean grpc)
            throws CertificateException, IOException {
        if (!useSsl) {
            LOGGER.warning("Not using SSL!");
            return null;
        }
        if (certificateDir != null) {
            try (InputStream certificateChain = new FileInputStream(certificateDir + "/fullchain.pem");
                    InputStream privateKey = new FileInputStream(certificateDir + "/privkey.pem")) {
                return build(SslContextBuilder.forServer(certificateChain, privateKey), grpc);
            }
        }
        LOGGER.warning("Using self-signed TLS certificate (ECDSA P-384)!");
        SelfSignedCertificate selfSigned = new SelfSignedCertificate(SELF_SIGNED_FQDN, SELF_SIGNED_ALGORITHM,
                SELF_SIGNED_P384_BITS);
        try {
            return build(SslContextBuilder.forServer(selfSigned.key(), selfSigned.cert()), grpc);
        } finally {
            selfSigned.delete();
        }
    }

    private static SslContext build(SslContextBuilder builder, boolean grpc) throws SSLException {
        SslProvider provider = SslProvider.isTlsv13Supported(SslProvider.OPENSSL)
                && (!grpc || SslProvider.isAlpnSupported(SslProvider.OPENSSL))
                        ? SslProvider.OPENSSL : SslProvider.JDK;
        if (grpc) {
            GrpcSslContexts.configure(builder, provider);
        } else {
            builder.sslProvider(provider);
        }
        builder.protocols(SslProtocols.TLS_v1_3);
        if (SslProvider.isOptionSupported(provider, OpenSslContextOption.GROUPS)) {
            try {
                return builder.option(OpenSslContextOption.GROUPS,
                        new String[] { "X25519MLKEM768", "X25519", "secp256r1", "secp384r1", "secp521r1" }).build();
            } catch (SSLException withHybrid) {
                try {
                    SslContext context = builder.option(OpenSslContextOption.GROUPS, null).build();
                    LOGGER.warning("Hybrid groups unavailable; using default native TLS 1.3 groups");
                    return context;
                } catch (SSLException withDefaults) {
                    withDefaults.addSuppressed(withHybrid);
                    throw withDefaults;
                }
            }
        }
        return builder.build();
    }
}
