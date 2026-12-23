package edu.wisc.cs.sdn.apps.loadbalancer;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

import org.openflow.protocol.OFMatch;
import org.openflow.protocol.OFMessage;
import org.openflow.protocol.OFOXMFieldType;
import org.openflow.protocol.OFPacketIn;
import org.openflow.protocol.OFPort;
import org.openflow.protocol.OFType;
import org.openflow.protocol.action.OFAction;
import org.openflow.protocol.action.OFActionOutput;
import org.openflow.protocol.action.OFActionSetField;
import org.openflow.protocol.instruction.OFInstruction;
import org.openflow.protocol.instruction.OFInstructionApplyActions;
import org.openflow.protocol.instruction.OFInstructionGotoTable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import edu.wisc.cs.sdn.apps.l3routing.IL3Routing;
import edu.wisc.cs.sdn.apps.util.ArpServer;
import edu.wisc.cs.sdn.apps.util.SwitchCommands;

import net.floodlightcontroller.core.FloodlightContext;
import net.floodlightcontroller.core.IFloodlightProviderService;
import net.floodlightcontroller.core.IOFMessageListener;
import net.floodlightcontroller.core.IOFSwitch.PortChangeType;
import net.floodlightcontroller.core.IOFSwitch;
import net.floodlightcontroller.core.IOFSwitchListener;
import net.floodlightcontroller.core.ImmutablePort;
import net.floodlightcontroller.core.module.FloodlightModuleContext;
import net.floodlightcontroller.core.module.FloodlightModuleException;
import net.floodlightcontroller.core.module.IFloodlightModule;
import net.floodlightcontroller.core.module.IFloodlightService;
import net.floodlightcontroller.devicemanager.IDevice;
import net.floodlightcontroller.devicemanager.IDeviceService;
import net.floodlightcontroller.devicemanager.internal.DeviceManagerImpl;
import net.floodlightcontroller.packet.ARP;
import net.floodlightcontroller.packet.Ethernet;
import net.floodlightcontroller.packet.IPv4;
import net.floodlightcontroller.packet.TCP;
import net.floodlightcontroller.util.MACAddress;

// Distributed load balancer SDN application.

public class LoadBalancer implements IFloodlightModule, IOFSwitchListener, IOFMessageListener
{
	public static final String MODULE_NAME = LoadBalancer.class.getSimpleName();
	
	private static final byte TCP_FLAG_SYN = 0x02;
	
	private static final short TCP_FLAG_RST = 0x04;
	
	private static final short TCP_FLAG_ACK = 0x10;
	
	// Rule priorities in this application's table (higher wins): catch-all rule that sends packets to the L3 routing table
	private static final short PRIORITY_DEFAULT = SwitchCommands.DEFAULT_PRIORITY;
	// rules that send virtual-IP TCP packets and ARP packets to the controller
	private static final short PRIORITY_TO_CONTROLLER = (short)(SwitchCommands.DEFAULT_PRIORITY + 1);
	// Connection-specific rerwite rules
	private static final short PRIORITY_CONNECTION = (short)(SwitchCommands.DEFAULT_PRIORITY + 2);
	
	private static final short IDLE_TIMEOUT = 20;
	
	// Interface to the logging system
    private static Logger log = LoggerFactory.getLogger(MODULE_NAME);
    
    // Interface to Floodlight core for interacting with connected switches
    private IFloodlightProviderService floodlightProv;
    
    // Interface to device manager service
    private IDeviceService deviceProv;
    
    // Interface to L3Routing application
    private IL3Routing l3RoutingApp;
    
    // Switch table in which rules should be installed
    private byte table;
    
    // Set of virtual IPs and the load balancer instances they correspond with
    private Map<Integer,LoadBalancerInstance> instances;

    //Loads dependencies and initializes data structutres
	@Override
	public void init(FloodlightModuleContext context) throws FloodlightModuleException 
	{
		log.info(String.format("Initializing %s...", MODULE_NAME));
		
		// Obtain table number from config
		Map<String,String> config = context.getConfigParams(this);
        this.table = Byte.parseByte(config.get("table"));
        
        // Create instances from config
        this.instances = new HashMap<Integer,LoadBalancerInstance>();
        String[] instanceConfigs = config.get("instances").split(";");
        for (String instanceConfig : instanceConfigs)
        {
        	String[] configItems = instanceConfig.split(" ");
        	if (configItems.length != 3)
        	{ 
        		log.error("Ignoring bad instance config: " + instanceConfig);
        		continue;
        	}
        	LoadBalancerInstance instance = new LoadBalancerInstance(configItems[0], configItems[1], configItems[2].split(","));
            this.instances.put(instance.getVirtualIP(), instance);
            log.info("Added load balancer instance: " + instance);
        }
        
		this.floodlightProv = context.getServiceImpl(IFloodlightProviderService.class);
        this.deviceProv = context.getServiceImpl(IDeviceService.class);
        this.l3RoutingApp = context.getServiceImpl(IL3Routing.class);
	}

	//Subscribes to events and performs other startup tasks
	@Override
	public void startUp(FloodlightModuleContext context) throws FloodlightModuleException 
	{
		log.info(String.format("Starting %s...", MODULE_NAME));
		this.floodlightProv.addOFSwitchListener(this);
		this.floodlightProv.addOFMessageListener(OFType.PACKET_IN, this);
	}
	
	/**
    Event handler called when a switch joins the network.
    @param DPID for the switch
    */
	@Override
	public void switchAdded(long switchId) 
	{
		IOFSwitch sw = this.floodlightProv.getSwitch(switchId);
		log.info(String.format("Switch s%d added", switchId));
		
		// TCP packets sent to each virtual IP go to the controller
		for (Integer virtualIP : this.instances.keySet())
		{
			OFMatch tcpToVirtualIP = new OFMatch();
			tcpToVirtualIP.setDataLayerType(Ethernet.TYPE_IPv4);
			tcpToVirtualIP.setNetworkProtocol(IPv4.PROTOCOL_TCP);
			tcpToVirtualIP.setNetworkDestination(virtualIP);
			SwitchCommands.installRule(sw, this.table, PRIORITY_TO_CONTROLLER, tcpToVirtualIP, this.buildSendToControllerInstructions());
		}
		
		// ARP packets go to the controller 
		OFMatch arpMatch = new OFMatch();
		arpMatch.setDataLayerType(Ethernet.TYPE_ARP);
		SwitchCommands.installRule(sw, this.table, PRIORITY_TO_CONTROLLER, arpMatch, this.buildSendToControllerInstructions());
		
		// Everythig else handled by the L3 routing table
		OFMatch matchAll = new OFMatch();
		List<OFInstruction> gotoRouting = Arrays.asList((OFInstruction) new OFInstructionGotoTable(this.l3RoutingApp.getTable()));
		SwitchCommands.installRule(sw, this.table, PRIORITY_DEFAULT, matchAll, gotoRouting);
	}
	
	/**
	Handle incoming packets sent from switches.
	@param sw switch on which the packet was received
	@param msg message from the switch
	@param cntx the Floodlight context in which the message should be handled
	@return indication whether another module should also process the packet
	*/
	@Override
	public net.floodlightcontroller.core.IListener.Command receive(IOFSwitch sw, OFMessage msg, FloodlightContext cntx) 
	{
		if (msg.getType() != OFType.PACKET_IN)
		{ 
			return Command.CONTINUE; 
		}
		OFPacketIn pktIn = (OFPacketIn)msg;
		
		// Handle the packet
		Ethernet ethPkt = new Ethernet();
		ethPkt.deserialize(pktIn.getPacketData(), 0, pktIn.getPacketData().length);
		
		if (Ethernet.TYPE_ARP == ethPkt.getEtherType())
		{
			this.handleArp(sw, pktIn, ethPkt);
		}
		else if (Ethernet.TYPE_IPv4 == ethPkt.getEtherType())
		{
			IPv4 ipPkt = (IPv4) ethPkt.getPayload();
			if (IPv4.PROTOCOL_TCP == ipPkt.getProtocol() && this.instances.containsKey(ipPkt.getDestinationAddress()))
			{
				this.handleTcpToVirtualIP(sw, pktIn, ethPkt, ipPkt);
			}
		}
		
		return Command.CONTINUE;
	}
	
	/* ------ Load balancing logic ------- */

	//Builds the instructions for a rule that sends packets to the controller
	private List<OFInstruction> buildSendToControllerInstructions()
	{
		OFAction toController = new OFActionOutput(OFPort.OFPP_CONTROLLER.getValue());
		return Arrays.asList((OFInstruction) new OFInstructionApplyActions(Arrays.asList(toController)));
	}
	
	// Answer ARP requests for a virtual IP with its virtual MAC (real hosts are handled by ArpServer)
	private void handleArp(IOFSwitch sw, OFPacketIn pktIn, Ethernet ethPkt)
	{
		ARP arpRequest = (ARP) ethPkt.getPayload();
		if (ARP.OP_REQUEST != arpRequest.getOpCode() || ARP.PROTO_TYPE_IP != arpRequest.getProtocolType())
		{ 
			return; 
		}
		
		int targetIP = IPv4.toIPv4Address(arpRequest.getTargetProtocolAddress());
		LoadBalancerInstance instance = this.instances.get(targetIP);
		if (null == instance)
		{ 
			return; 
		}
		
		// Build the ARP reply: "virtual IP is at virtual MAC"
		ARP arpReply = new ARP();
		arpReply.setHardwareType(ARP.HW_TYPE_ETHERNET);
		arpReply.setProtocolType(ARP.PROTO_TYPE_IP);
		arpReply.setHardwareAddressLength((byte) Ethernet.DATALAYER_ADDRESS_LENGTH);
		arpReply.setProtocolAddressLength((byte) 4);
		arpReply.setOpCode(ARP.OP_REPLY);
		arpReply.setSenderHardwareAddress(instance.getVirtualMAC());
		arpReply.setSenderProtocolAddress(IPv4.toIPv4AddressBytes(targetIP));
		arpReply.setTargetHardwareAddress(arpRequest.getSenderHardwareAddress());
		arpReply.setTargetProtocolAddress(arpRequest.getSenderProtocolAddress());
		
		Ethernet ethReply = new Ethernet();
		ethReply.setEtherType(Ethernet.TYPE_ARP);
		ethReply.setSourceMACAddress(instance.getVirtualMAC());
		ethReply.setDestinationMACAddress(ethPkt.getSourceMACAddress());
		ethReply.setPayload(arpReply);
		
		log.info(String.format("Sending ARP reply %s -> %s", IPv4.fromIPv4Address(targetIP), MACAddress.valueOf(instance.getVirtualMAC()).toString()));
		SwitchCommands.sendPacket(sw, (short) pktIn.getInPort(), ethReply);
	}
	
	//TCP to a virtual IP with no matching rule: SYN = new conection, anything else = reset
	private void handleTcpToVirtualIP(IOFSwitch sw, OFPacketIn pktIn, Ethernet ethPkt, IPv4 ipPkt)
	{
		TCP tcpPkt = (TCP) ipPkt.getPayload();
		LoadBalancerInstance instance = this.instances.get(ipPkt.getDestinationAddress());
		
		boolean isSyn = (tcpPkt.getFlags() & TCP_FLAG_SYN) != 0 && (tcpPkt.getFlags() & TCP_FLAG_ACK) == 0;
		if (isSyn)
		{
			this.installConnectionRules(sw, instance, ipPkt, tcpPkt);
		}
		else
		{
			this.sendTcpReset(sw, pktIn, ethPkt, ipPkt, tcpPkt);
		}
	}
	
	//Picks the next srver for a new connection (round-robin) and installs the two address-rewriting rules for the connection
	private void installConnectionRules(IOFSwitch sw, LoadBalancerInstance instance, IPv4 ipPkt, TCP tcpPkt)
	{
		int clientIP = ipPkt.getSourceAddress();
		int virtualIP = instance.getVirtualIP();
		short clientPort = (short) tcpPkt.getSourcePort();
		short servicePort = (short) tcpPkt.getDestinationPort();
		
		int serverIP = instance.getNextHostIP();
		byte[] serverMAC = this.getHostMACAddress(serverIP);
		if (null == serverMAC)
		{
			log.error("Unknown MAC address for server " + IPv4.fromIPv4Address(serverIP));
			return;
		}
		
		// Client -> virtual IP: rewrite destnation to the chosen server
		OFMatch clientToServer = new OFMatch();
		clientToServer.setDataLayerType(Ethernet.TYPE_IPv4);
		clientToServer.setNetworkProtocol(IPv4.PROTOCOL_TCP);
		clientToServer.setNetworkSource(clientIP);
		clientToServer.setNetworkDestination(virtualIP);
		clientToServer.setTransportSource(clientPort);
		clientToServer.setTransportDestination(servicePort);
		
		List<OFAction> rewriteDst = Arrays.asList((OFAction) new OFActionSetField(OFOXMFieldType.ETH_DST, serverMAC), (OFAction) new OFActionSetField(OFOXMFieldType.IPV4_DST, serverIP));
		SwitchCommands.installRule(sw, this.table, PRIORITY_CONNECTION, clientToServer, this.buildRewriteInstructions(rewriteDst), SwitchCommands.NO_TIMEOUT, IDLE_TIMEOUT);
		
		// Server -> client: rewrite source back to the virtual IP/MAC
		OFMatch serverToClient = new OFMatch();
		serverToClient.setDataLayerType(Ethernet.TYPE_IPv4);
		serverToClient.setNetworkProtocol(IPv4.PROTOCOL_TCP);
		serverToClient.setNetworkSource(serverIP);
		serverToClient.setNetworkDestination(clientIP);
		serverToClient.setTransportSource(servicePort);
		serverToClient.setTransportDestination(clientPort);
		
		List<OFAction> rewriteSrc = Arrays.asList((OFAction) new OFActionSetField(OFOXMFieldType.ETH_SRC, instance.getVirtualMAC()), (OFAction) new OFActionSetField(OFOXMFieldType.IPV4_SRC, virtualIP));
		SwitchCommands.installRule(sw, this.table, PRIORITY_CONNECTION, serverToClient, this.buildRewriteInstructions(rewriteSrc), SwitchCommands.NO_TIMEOUT, IDLE_TIMEOUT);
		
		log.info(String.format("New connection %s:%d -> %s:%d assigned to %s", IPv4.fromIPv4Address(clientIP), clientPort & 0xffff, IPv4.fromIPv4Address(virtualIP), servicePort & 0xffff, IPv4.fromIPv4Address(serverIP)));
	}
	
	// Builds instructions that apply rewrite actions and then send the packet to the L3 routing table for forwarding
	private List<OFInstruction> buildRewriteInstructions(List<OFAction> actions)
	{
		return Arrays.asList((OFInstruction) new OFInstructionApplyActions(actions), (OFInstruction) new OFInstructionGotoTable(this.l3RoutingApp.getTable()));
	}
	
	// Sends a TCP reset back to a client whose packet belongs to a connection that has no connection-specific rule (e.g. the rule idled out)
	private void sendTcpReset(IOFSwitch sw, OFPacketIn pktIn, Ethernet ethPkt, IPv4 ipPkt, TCP tcpPkt)
	{
		TCP tcpReset = new TCP();
		tcpReset.setSourcePort(tcpPkt.getDestinationPort());
		tcpReset.setDestinationPort(tcpPkt.getSourcePort());
		tcpReset.setSequence(tcpPkt.getAcknowledge());
		tcpReset.setAcknowledge(tcpPkt.getSequence());
		tcpReset.setFlags(TCP_FLAG_RST);
		tcpReset.setWindowSize((short) 0);
		
		IPv4 ipReset = new IPv4();
		ipReset.setTtl((byte) 64);
		ipReset.setProtocol(IPv4.PROTOCOL_TCP);
		ipReset.setSourceAddress(ipPkt.getDestinationAddress());
		ipReset.setDestinationAddress(ipPkt.getSourceAddress());
		ipReset.setPayload(tcpReset);
		
		Ethernet ethReset = new Ethernet();
		ethReset.setEtherType(Ethernet.TYPE_IPv4);
		ethReset.setSourceMACAddress(ethPkt.getDestinationMACAddress());
		ethReset.setDestinationMACAddress(ethPkt.getSourceMACAddress());
		ethReset.setPayload(ipReset);
		
		log.info(String.format("Sending TCP reset to %s:%d", IPv4.fromIPv4Address(ipPkt.getSourceAddress()), tcpPkt.getSourcePort() & 0xffff));
		SwitchCommands.sendPacket(sw, (short) pktIn.getInPort(), ethReset);
	}
	
	/**
	*Returns the MAC address for a host, given the host's IP address.
	*@param hostIPAddress the host's IP address
	@return the hosts's MAC address, null if unknown
	*/
	private byte[] getHostMACAddress(int hostIPAddress)
	{
		Iterator<? extends IDevice> iterator = this.deviceProv.queryDevices(null, null, hostIPAddress, null, null);
		if (!iterator.hasNext())
		{ 
			return null; 
		}
		IDevice device = iterator.next();
		return MACAddress.valueOf(device.getMACAddress()).toBytes();
	}

	/**
	*Event handler called when a switch leaves the network.
	*@param DPID for the switch
	*/
	@Override
	public void switchRemoved(long switchId) 
	{  
		//Nothing to do here
	}

	/**
	*Event handler called when the controller becomes the master for a switch.
	*@param DPID for the switch
	*/
	@Override
	public void switchActivated(long switchId)
	{ 
		//Nothing to do here 
	}

	@Override
	public void switchPortChanged(long switchId, ImmutablePort port, PortChangeType type) 
	{ 
		//Nothing to do here
	}

	@Override
	public void switchChanged(long switchId) 
	{ 
		//Nothing to do here
	}
	
    // Tells the module sytem which services we provide
	@Override
	public Collection<Class<? extends IFloodlightService>> getModuleServices() 
	{ 
		return null; 
	}

	@Override
	public Map<Class<? extends IFloodlightService>, IFloodlightService> getServiceImpls() 
	{ 
		return null; 
	}

	@Override
	public Collection<Class<? extends IFloodlightService>> getModuleDependencies() 
	{
		Collection<Class<? extends IFloodlightService >> floodlightService = new ArrayList<Class<? extends IFloodlightService>>();
        floodlightService.add(IFloodlightProviderService.class);
        floodlightService.add(IDeviceService.class);
        floodlightService.add(IL3Routing.class);
        return floodlightService;
	}

	/**
	Gets a name for this module.
	@return name for this module
	*/
	@Override
	public String getName() 
	{ 
		return MODULE_NAME; 
	}

	// Checks if events must be passed to another module before this module is notified of the event.
	@Override
	public boolean isCallbackOrderingPrereq(OFType type, String name) 
	{
		return (OFType.PACKET_IN == type && (name.equals(ArpServer.MODULE_NAME) || name.equals(DeviceManagerImpl.MODULE_NAME))); 
	}

	@Override
	public boolean isCallbackOrderingPostreq(OFType type, String name) 
	{ 
		return false; 
	}
}
