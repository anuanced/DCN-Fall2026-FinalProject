package edu.brown.cs.sdn.apps.sps;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import edu.brown.cs.sdn.apps.util.Host;
import edu.brown.cs.sdn.apps.util.SwitchCommands;

import org.openflow.protocol.OFMatch;
import org.openflow.protocol.action.OFAction;
import org.openflow.protocol.action.OFActionOutput;
import org.openflow.protocol.instruction.OFInstruction;
import org.openflow.protocol.instruction.OFInstructionApplyActions;

import net.floodlightcontroller.core.IFloodlightProviderService;
import net.floodlightcontroller.core.IOFSwitch;
import net.floodlightcontroller.core.IOFSwitch.PortChangeType;
import net.floodlightcontroller.core.IOFSwitchListener;
import net.floodlightcontroller.core.ImmutablePort;
import net.floodlightcontroller.core.module.FloodlightModuleContext;
import net.floodlightcontroller.core.module.FloodlightModuleException;
import net.floodlightcontroller.core.module.IFloodlightModule;
import net.floodlightcontroller.core.module.IFloodlightService;
import net.floodlightcontroller.devicemanager.IDevice;
import net.floodlightcontroller.devicemanager.IDeviceListener;
import net.floodlightcontroller.devicemanager.IDeviceService;
import net.floodlightcontroller.linkdiscovery.ILinkDiscoveryListener;
import net.floodlightcontroller.linkdiscovery.ILinkDiscoveryService;
import net.floodlightcontroller.packet.Ethernet;
import net.floodlightcontroller.routing.Link;

//Part 3 - Shortest Path Switching

public class ShortestPathSwitching implements IFloodlightModule, IOFSwitchListener, ILinkDiscoveryListener, IDeviceListener, InterfaceShortestPathSwitching
{
	public static final String MODULE_NAME = ShortestPathSwitching.class.getSimpleName();
	
	// Interface to the logging system
    private static Logger log = LoggerFactory.getLogger(MODULE_NAME);
    
    // Interface to Floodlight core for interacting with connected switches
    private IFloodlightProviderService floodlightProv;

    // Interface to link discovery service
    private ILinkDiscoveryService linkDiscProv;

    // Interface to device manager service
    private IDeviceService deviceProv;
    
    // Switch table in which rules should be installed
    private byte table;
    
    // Map of hosts to devices
    private Map<IDevice,Host> knownHosts;

	//Loads dependencies and initializes data structures
	@Override
	public void init(FloodlightModuleContext context) throws FloodlightModuleException 
	{
		log.info(String.format("Initializing %s...", MODULE_NAME));
		Map<String,String> config = context.getConfigParams(this);
        this.table = Byte.parseByte(config.get("table"));
        
		this.floodlightProv = context.getServiceImpl(IFloodlightProviderService.class);
        this.linkDiscProv = context.getServiceImpl(ILinkDiscoveryService.class);
        this.deviceProv = context.getServiceImpl(IDeviceService.class);
        
        this.knownHosts = new ConcurrentHashMap<IDevice,Host>();
	}

	//Subscribes to events and performs other startup tasks
	@Override
	public void startUp(FloodlightModuleContext context) throws FloodlightModuleException 
	{
		log.info(String.format("Starting %s...", MODULE_NAME));
		this.floodlightProv.addOFSwitchListener(this);
		this.linkDiscProv.addListener(this);
		this.deviceProv.addListener(this);
		
	}
	
	//Gets the table in which this application instals rules
	public byte getTable()
	{ 
		return this.table; 
	}
	
    //Get a list of all known hosts in the network
    private Collection<Host> getHosts()
    { 
		return this.knownHosts.values(); 
	}
	
    //Gets a map of all active switches in the network. Switch DPID is used as the key
	private Map<Long, IOFSwitch> getSwitches()
    { 
		return floodlightProv.getAllSwitchMap(); 
	}
	
    //Gets a list of all active links in the network
    private Collection<Link> getLinks()
    { 
		return linkDiscProv.getLinks().keySet(); 
	}

    
    /* ------ Routing Helpers ------- */
	
    // Match = "IPv4 packet whose destination MAC is this host's MAC"
    // Every rule for a host uses the same match, which also makes deleting them easy later.
    private OFMatch buildMatchForHost(Host host)
    {
        OFMatch match = new OFMatch();
        match.setDataLayerType(Ethernet.TYPE_IPv4);
        match.setDataLayerDestination(Ethernet.toByteArray(host.getMACAddress()));
        return match;
    }

    // Action = just send the pakcet out of one port
    private List<OFInstruction> buildOutputInstructions(int port)
    {
        OFAction output = new OFActionOutput((short) port);
        OFInstruction applyActions = new OFInstructionApplyActions(Arrays.asList(output));
        return Arrays.asList(applyActions);
    }

    // Bellman-Ford towards one destination switch
    // Returns: switch id -> port that switch should use to get closer
    // Floodlight gives links one direction at a time (src -> dst) and lists both directions of a cable. So for a link u -> v: if v already knows how far it is from the destination, u can go through v, and the port u uses is the link's src port
    private Map<Long, Integer> computeNextHopPorts(long dstSwitchId)
    {
        Collection<Long> switchIds = this.getSwitches().keySet();
        Collection<Link> links = this.getLinks();

        Map<Long, Integer> dist = new HashMap<Long, Integer>();
        Map<Long, Integer> nextHopPort = new HashMap<Long, Integer>();
        for (Long switchId : switchIds)
        { 
			dist.put(switchId, Integer.MAX_VALUE); 
		}
        dist.put(dstSwitchId, 0);

        for (int i = 1; i < switchIds.size(); i++)
        {
            boolean changed = false;
            for (Link link : links)
            {
                long u = link.getSrc();
                long v = link.getDst();
                Integer distU = dist.get(u);
                Integer distV = dist.get(v);
                
                if (null == distU || null == distV || Integer.MAX_VALUE == distV)
                { 
					continue; 
				}

                if (distV + 1 < distU)
                {
                    dist.put(u, distV + 1);
                    int srcPort = link.getSrcPort();
                    nextHopPort.put(u, srcPort);
                    changed = true;
                }
            }
            if (!changed)
            { 
				break; 
			}
        }

        return nextHopPort;
    }

    // Work out paths to this host and put a rule on every switch that can reach it.
    private synchronized void installRulesForHost(Host host)
    {
        // cant route to a host if we don't know its IP or where it's plugged in
        if (null == host.getIPv4Address() || !host.isAttachedToSwitch() || null == host.getPort())
        { 
			return; 
		}

        long dstSwitchId = host.getSwitch().getId();
        Map<Long, Integer> nextHopPorts = this.computeNextHopPorts(dstSwitchId);
        OFMatch match = this.buildMatchForHost(host);

        for (IOFSwitch sw : this.getSwitches().values())
        {
            Integer outPort;
            if (sw.getId() == dstSwitchId)
            {
                // this switch is the host's own switch -> port the host is on
                outPort = host.getPort();
            }
            else
            {
                outPort = nextHopPorts.get(sw.getId());
            }

            // no path from this switch right now, skip it
            if (null == outPort)
            { 
				continue; 
			}

            SwitchCommands.installRule(sw, this.table, SwitchCommands.DEFAULT_PRIORITY, match, this.buildOutputInstructions(outPort), SwitchCommands.NO_TIMEOUT, SwitchCommands.NO_TIMEOUT);
        }
        log.info(String.format("Installed routes to host %s", host.getName()));
    }

    // Delete this host's rule from every switch.
    private synchronized void removeRulesForHost(Host host)
    {
        OFMatch match = this.buildMatchForHost(host);
        for (IOFSwitch sw : this.getSwitches().values())
        { 
			SwitchCommands.removeRules(sw, this.table, match); 
		}
        log.info(String.format("Removed routes to host %s", host.getName()));
    }

    // A switch or link changed, so any path might be different now: redo every host from scratch
    private synchronized void updateAllRoutes()
    {
        for (Host host : this.getHosts())
        {
            this.removeRulesForHost(host);
            this.installRulesForHost(host);
        }
    }

    /**
    Event handler called when a host joins the network.
    @param device information about the host
    */
	@Override
	public void deviceAdded(IDevice device) 
	{
		Host host = new Host(device, this.floodlightProv);
		// We only care about a new host if we know its IP
		if (host.getIPv4Address() != null)
		{
			log.info(String.format("Host %s added", host.getName()));
			this.knownHosts.put(device, host);
			
			// new host -> install paths to it
			this.installRulesForHost(host);
		}
	}

	/**
    Event handler called when a host is no longer attached to a switch.
    @param device information about the host
    */
	@Override
	public void deviceRemoved(IDevice device) 
	{
		Host host = this.knownHosts.get(device);
		if (null == host)
		{
			host = new Host(device, this.floodlightProv);
			this.knownHosts.put(device, host);
		}
		
		log.info(String.format("Host %s is no longer attached to a switch", host.getName()));
		
		// host is gone -> its rules are useless now
		this.removeRulesForHost(host);
	}

	/**
    Event handler called when a host moves within the network.
    @param device information about the host
    */
	@Override
	public void deviceMoved(IDevice device) 
	{
		Host host = this.knownHosts.get(device);
		if (null == host)
		{
			host = new Host(device, this.floodlightProv);
			this.knownHosts.put(device, host);
		}
		
		if (!host.isAttachedToSwitch())
		{
			this.deviceRemoved(device);
			return;
		}
		log.info(String.format("Host %s moved to s%d:%d", host.getName(), host.getSwitch().getId(), host.getPort()));
		
		// host moved -> drop old paths, compute new ones from its new spot
		this.removeRulesForHost(host);
		this.installRulesForHost(host);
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
		
		this.updateAllRoutes();
	}

	/**
	Event handler called when a switch leaves the network.
	@param DPID for the switch
	*/
	@Override
	public void switchRemoved(long switchId) 
	{
		IOFSwitch sw = this.floodlightProv.getSwitch(switchId);
		log.info(String.format("Switch s%d removed", switchId));
		
		this.updateAllRoutes();
	}

	/**
	Event handler called when multiple links go up or down.
	@param updateList information about the change in each link's state
	*/
	@Override
	public void linkDiscoveryUpdate(List<LDUpdate> updateList) 
	{
		for (LDUpdate update : updateList)
		{
			// If we only know the switch & port for one end of the link, then the lnk must be from a switch to a host
			if (0 == update.getDst())
			{
				log.info(String.format("Link s%s:%d -> host updated", update.getSrc(), update.getSrcPort()));
			}
			// Otherwise, the link is between two switches
			else
			{
				log.info(String.format("Link s%s:%d -> %s:%d updated", update.getSrc(), update.getSrcPort(), update.getDst(), update.getDstPort()));
			}
		}
		
		this.updateAllRoutes();
	}

	/**
	Event handler called when link goes up or down.
	@param update information about the change in the link stage
	*/
	@Override
	public void linkDiscoveryUpdate(LDUpdate update) 
	{ 
		this.linkDiscoveryUpdate(Arrays.asList(update)); 
	}
	
	/**
    Event handler called when the IP address of a host changes.
    @param device information about the host
    */
	@Override
	public void deviceIPV4AddrChanged(IDevice device) 
	{ 
		this.deviceAdded(device); 
	}

	/**
    Event handler called when the VLAN of a host changes.
    @param device information about the host
     */
	@Override
	public void deviceVlanChanged(IDevice device) 
	{ 
		//Nothing to do here 
	}
	
	/**
	Event handler called when the controller becomes the master for a switch.
	@param DPID for the switch
	 */
	@Override
	public void switchActivated(long switchId) 
	{ 
		//Nothing to do here 
	}

	/**
	Event handler called when some attribute of a switch changes.
	@param DPID for the switch
	 */
	@Override
	public void switchChanged(long switchId) 
	{  
		//Nothing to do here
	}
	
	/**
	Event handler called when a port on a switch goes up or down, or is added or removed.
	@param DPID for the switch
	@param port the port on the switch whose status chanfed
	@param type the type of status change (up, down, add, remove)
	*/
	@Override
	public void switchPortChanged(long switchId, ImmutablePort port, PortChangeType type) 
	{ 
		//Nothing to do here 
	}

	/**
	Gets a name for this module.
	@return name for this module
	*/
	@Override
	public String getName() 
	{ 
		return this.MODULE_NAME; 
	}

	/**
	Check if events must be passed to another module before this module is notified of the event.
	*/
	@Override
	public boolean isCallbackOrderingPrereq(String type, String name) 
	{ 
		return false; 
	}

	/**
	Check if events must be passed to another module after this module has been notified of the event.
	*/
	@Override
	public boolean isCallbackOrderingPostreq(String type, String name) 
	{ 
		return false; 
	}
	
    /**
    Tell the module system which services we provide
    */
	@Override
	public Collection<Class<? extends IFloodlightService>> getModuleServices() 
	{
		Collection<Class<? extends IFloodlightService>> services = new ArrayList<Class<? extends IFloodlightService>>();
		services.add(InterfaceShortestPathSwitching.class);
		return services; 
	}

	/**
    Tell the module system whch services we implement
    */
	@Override
	public Map<Class<? extends IFloodlightService>, IFloodlightService> getServiceImpls() 
	{ 
        Map<Class<? extends IFloodlightService>, IFloodlightService> services = new HashMap<Class<? extends IFloodlightService>, IFloodlightService>();
        services.put(InterfaceShortestPathSwitching.class, this);
        return services;
	}

	/**
    Tell the module system which modules we depend on
    */
	@Override
	public Collection<Class<? extends IFloodlightService>> getModuleDependencies() 
	{
		Collection<Class<? extends IFloodlightService >> modules = new ArrayList<Class<? extends IFloodlightService>>();
		modules.add(IFloodlightProviderService.class);
		modules.add(ILinkDiscoveryService.class);
		modules.add(IDeviceService.class);
        return modules;
	}
}