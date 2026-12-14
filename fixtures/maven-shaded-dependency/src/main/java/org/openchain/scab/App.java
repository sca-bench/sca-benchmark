package org.openchain.scab;

import io.grpc.ManagedChannel;
import io.grpc.netty.shaded.io.grpc.netty.NettyChannelBuilder;
import io.grpc.netty.shaded.io.netty.util.Version;

public class App {
    public static void main(String[] args) throws InterruptedException {
        String target = args.length > 0 ? args[0] : "localhost:50051";
        ManagedChannel channel = NettyChannelBuilder.forTarget(target).usePlaintext().build();
        System.out.println(channel.authority() + " " + Version.identify().keySet());
        channel.shutdownNow();
    }
}
