import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import com.google.protobuf.Empty;

import de.ep_u_nw.ip_location_server.grpc.generated.IPLocationServiceGrpc;
import de.ep_u_nw.ip_location_server.grpc.generated.LookupResult;
import de.ep_u_nw.ip_location_server.util.TlsContexts;
import io.grpc.ManagedChannel;
import io.grpc.Server;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.NettyChannelBuilder;
import io.grpc.netty.NettyServerBuilder;
import io.grpc.stub.StreamObserver;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.SslProtocols;
import io.netty.handler.ssl.SslProvider;
import io.netty.handler.ssl.util.SelfSignedCertificate;

public class TlsContextsTest {
    @Rule
    public TemporaryFolder temp = new TemporaryFolder();

    @Test
    public void grpcNegotiatesH2OverTls13ButRejectsTls12() throws Exception {
        Path certDir = temp.newFolder().toPath();
        Path cert = certDir.resolve("fullchain.pem");
        SelfSignedCertificate selfSigned = new SelfSignedCertificate("localhost", "EC", 384);
        try {
            Files.copy(selfSigned.certificate().toPath(), cert);
            Files.copy(selfSigned.privateKey().toPath(), certDir.resolve("privkey.pem"));
        } finally {
            selfSigned.delete();
        }

        LookupResult expected = LookupResult.newBuilder().setIpString("127.0.0.1").build();
        Server server = NettyServerBuilder.forAddress(new InetSocketAddress("127.0.0.1", 0))
                .sslContext(TlsContexts.forGrpcServer(true, certDir.toString()))
                .addService(new IPLocationServiceGrpc.IPLocationServiceImplBase() {
                    @Override
                    public void me(Empty request, StreamObserver<LookupResult> observer) {
                        observer.onNext(expected);
                        observer.onCompleted();
                    }
                }).build().start();
        try {
            assertEquals(expected, callMe(server, cert, SslProtocols.TLS_v1_3));
            StatusRuntimeException error = assertThrows(StatusRuntimeException.class,
                    () -> callMe(server, cert, SslProtocols.TLS_v1_2));
            assertEquals(Status.Code.UNAVAILABLE, error.getStatus().getCode());
        } finally {
            server.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
        }
    }

    private static LookupResult callMe(Server server, Path cert, String protocol) throws Exception {
        ManagedChannel channel = NettyChannelBuilder.forAddress("localhost", server.getPort())
                .sslContext(GrpcSslContexts.configure(SslContextBuilder.forClient(), SslProvider.JDK)
                        .trustManager(cert.toFile()).protocols(protocol).build())
                .build();
        try {
            return IPLocationServiceGrpc.newBlockingStub(channel).withDeadlineAfter(5, TimeUnit.SECONDS)
                    .me(Empty.getDefaultInstance());
        } finally {
            channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
        }
    }
}
