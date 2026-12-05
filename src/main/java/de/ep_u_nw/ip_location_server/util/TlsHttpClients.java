package de.ep_u_nw.ip_location_server.util;

import java.util.Collections;

import okhttp3.ConnectionSpec;
import okhttp3.OkHttpClient;
import okhttp3.TlsVersion;

/** Outbound HTTPS clients restricted to TLS 1.3. */
public final class TlsHttpClients {
    private TlsHttpClients() {
    }

    public static OkHttpClient.Builder tls13Builder() {
        ConnectionSpec tls13 = new ConnectionSpec.Builder(ConnectionSpec.RESTRICTED_TLS)
                .tlsVersions(TlsVersion.TLS_1_3)
                .build();
        return new OkHttpClient.Builder().connectionSpecs(Collections.singletonList(tls13));
    }
}
