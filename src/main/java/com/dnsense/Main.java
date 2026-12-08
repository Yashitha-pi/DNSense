package com.dnsense;

import com.dnsense.client.CliClientMain;
import com.dnsense.server.DNSServer;
import com.dnsense.server.ServerConfig;
import com.dnsense.ui.MainApplication;
import javafx.application.Application;

public class Main {
    public static void main(String[] args) throws Exception {
        if (args.length > 0 && "--server".equalsIgnoreCase(args[0])) {
            ServerConfig config = ServerConfig.loadDefault();
            DNSServer server = new DNSServer(config);
            Runtime.getRuntime().addShutdownHook(new Thread(server::close));
            server.start();
            System.out.println("DNSense TCP Server running on " + config.getBindAddress() + ":" + server.getLocalPort());
            Thread.currentThread().join();
        } else if (args.length > 0 && "--client".equalsIgnoreCase(args[0])) {
            String[] clientArgs = new String[Math.max(0, args.length - 1)];
            System.arraycopy(args, 1, clientArgs, 0, clientArgs.length);
            CliClientMain.main(clientArgs);
        } else {
            ServerConfig config = ServerConfig.loadDefault();
            DNSServer server = new DNSServer(config);
            server.start();
            MainApplication.setEmbeddedServer(server);
            Application.launch(MainApplication.class, args);
        }
    }
}
