/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.mbeans;

import java.io.IOException;
import java.net.ServerSocket;
import java.rmi.Remote;
import java.rmi.RemoteException;
import java.rmi.registry.LocateRegistry;
import java.rmi.registry.Registry;
import java.rmi.server.UnicastRemoteObject;

import javax.management.remote.JMXConnector;
import javax.management.remote.JMXConnectorFactory;
import javax.management.remote.JMXServiceURL;
import javax.management.remote.rmi.RMIServer;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.Lifecycle;
import org.apache.catalina.LifecycleEvent;
import org.apache.catalina.core.StandardServer;

/**
 * Tests for the RMI registry created by {@link JmxRemoteLifecycleListener}.
 * A local attacker must not be able to manipulate the registry (bind, rebind
 * or unbind) to replace the JMX connector stub with their own object and
 * capture the credentials JMX clients use (CVE-2019-12418).
 */
public class TestJmxRemoteLifecycleListener {

    private static final String JMX_NAME = "jmxrmi";

    private JmxRemoteLifecycleListener listener;
    private StandardServer server;
    private int registryPort;
    private Remote attackerObject;


    @Before
    public void startListener() throws Exception {
        registryPort = getFreePort();

        server = new StandardServer();
        listener = new JmxRemoteLifecycleListener();
        listener.setRmiBindAddress("localhost");
        listener.setRmiRegistryPortPlatform(registryPort);
        listener.setRmiServerPortPlatform(getFreePort());
        listener.setRmiRegistrySSL(false);
        listener.setRmiServerSSL(false);
        listener.setAuthenticate(false);

        listener.lifecycleEvent(new LifecycleEvent(server, Lifecycle.START_EVENT, null));
        Assert.assertNotNull("JMX connector server failed to start", listener.csPlatform);
    }


    @After
    public void stopListener() throws Exception {
        if (attackerObject != null) {
            UnicastRemoteObject.unexportObject(attackerObject, true);
            attackerObject = null;
        }
        if (listener != null) {
            listener.lifecycleEvent(new LifecycleEvent(server, Lifecycle.STOP_EVENT, null));
        }
    }


    @Test
    public void testLookup() throws Exception {
        Registry registry = getRegistry();

        Assert.assertTrue(registry.lookup(JMX_NAME) instanceof RMIServer);
        Assert.assertArrayEquals(new String[] { JMX_NAME }, registry.list());
    }


    @Test
    public void testJmxConnection() throws Exception {
        JMXServiceURL url = new JMXServiceURL(
                "service:jmx:rmi:///jndi/rmi://localhost:" + registryPort + "/" + JMX_NAME);
        try (JMXConnector connector = JMXConnectorFactory.connect(url)) {
            Assert.assertTrue(
                    connector.getMBeanServerConnection().getMBeanCount().intValue() > 0);
        }
    }


    @Test
    public void testRebindJmxNameIsIgnored() throws Exception {
        Registry registry = getRegistry();

        // Local attacker tries to replace the JMX connector stub
        registry.rebind(JMX_NAME, exportAttackerObject());

        Remote bound = registry.lookup(JMX_NAME);
        Assert.assertFalse(bound instanceof AttackerRemote);
        Assert.assertTrue(bound instanceof RMIServer);
    }


    @Test
    public void testUnbindAndBindJmxNameIsIgnored() throws Exception {
        Registry registry = getRegistry();

        // Local attacker tries to remove the JMX connector stub and bind their
        // own object in its place
        registry.unbind(JMX_NAME);
        registry.bind(JMX_NAME, exportAttackerObject());

        Remote bound = registry.lookup(JMX_NAME);
        Assert.assertFalse(bound instanceof AttackerRemote);
        Assert.assertTrue(bound instanceof RMIServer);
        Assert.assertArrayEquals(new String[] { JMX_NAME }, registry.list());
    }


    @Test
    public void testBindOtherNameIsIgnored() throws Exception {
        Registry registry = getRegistry();

        registry.bind("attacker", exportAttackerObject());

        Assert.assertNull(registry.lookup("attacker"));
        Assert.assertArrayEquals(new String[] { JMX_NAME }, registry.list());
        Assert.assertTrue(registry.lookup(JMX_NAME) instanceof RMIServer);
    }


    private Registry getRegistry() throws RemoteException {
        return LocateRegistry.getRegistry("localhost", registryPort);
    }


    private Remote exportAttackerObject() throws RemoteException {
        attackerObject = new AttackerRemoteImpl();
        return UnicastRemoteObject.exportObject(attackerObject, 0);
    }


    private static int getFreePort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }


    public interface AttackerRemote extends Remote {
        String capture(String credentials) throws RemoteException;
    }


    private static class AttackerRemoteImpl implements AttackerRemote {
        @Override
        public String capture(String credentials) {
            return credentials;
        }
    }
}
