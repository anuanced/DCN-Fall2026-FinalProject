DCN Fall 2026 - Assignment 8: Final Project
CSCI-GA.2262-001, Data Communications and Networks
Team Members:
Anusha Thosar (N19503206)
Tanvi Patel (N10535701)
Nynitha Reddy (N11478909)

1) OVERVIEW:

This project implements two SDN applications as Floodlight modules, running on Open vSwitch switches emulated by Mininet (OpenFlow 1.3):

* Part 3 - ShortestPathSwitching: Installs flows to ensure that any host can communicate with any other host via a minimum number of hops – even where there are loops in the network.
* Part 4 - LoadBalancer: A distributd load-balancing service which distributes new TCP connections to a virtual IP address across a collection of physical servers. It co-ordinates with L3Routing (Part 3) using two flow tables to perform this function.

* Files written/completed for this project:
	- Part 3: sps/ShortestPathSwitching.java
	- Part 4: loadbalancer/LoadBalancer.java, l3routing/L3Routing.java


2) PART 3 - SHORTEST PATH SWITCHING:

2.1 Routing model: A network is represented as a directed graph where switches are vertices and links provided by Floodlight’s link discovery mechanism represent edges. Each physical link is reported twice - once for each direction (src-switch/port to dst-switch/port). All links have unit cost and so shortest paths are those involving minimal number of switches.

2.2 Algorithm (computeNextHopPorts): For each host h connected to switch d, we execute Bellman-Ford to compute paths to d. Initially, dist[d] is set to 0 and all other switches have distances initialised to "infinity". For each link u->v, if v has a defined distance and dist[v]+1 < dist[u], then dist[u] becomes dist[v]+1 and u’s next hop port is set to the source port of the arc on u. Up to |V|-1 rounds are used and processing halts prematurely if there is no change in a round. This produces for each switch a port which provides a one hop step toward switch d. The cost is O(|V|*|E|) per destination.

2.3 Flow rules (installRulesForHost): For each host h, one rule is added on all switches capable of reaching the switch that hosts h. Rules are added to the table specified in the .prop file:
	- match: eth_type=IPv4 and eth_dst=[MAC address of h]
	- action: output on next hop port (or on h’s port if the switch is h’s)
	- priority: SwitchCommands.DEFAULT_PRIORITY (no idle or hard time-out)

All rules for a particular host share the smae match. Thus removeRulesForHost can send just one OFPFC_DELETE message to decommission all rules associated with a particular host on a switch. As all rules direct packets towards the destination switch, packets are never circulated – even in networks containing loops (for example, triangle and mesh and someloops networks).

2.4 Event handling:
- deviceAdded / deviceIPV4AddrChanged -> install routes to that host
- deviceRemoved -> remove that host's rules
- deviceMoved -> remove, then reinstall from the host's new location
- switchAdded / switchRemoved -> recompute routes for all hosts
- linkDiscoveryUpdate -> recompute routes for all hosts
deviceVlanChanged, switchActivated, switchChanged and switchPortChanged are required by the listener interfaces but do nothing (port changes already arrive as link updates).

Recomputing everything on switch/link changes is simpler than updatng only the affected paths; the spec allows either. Host events only touch the affected host. The rule-update methods are synchronized because Floodlight delivers events on several threads.

2.5 Design choices:
- Bellman-Ford instead of Dijkstra: with unit link costs both give the same paths; Bellman-Ford is shorter and needs no priority queue.
- Match on destination MAC (as the Part 3 To-Do describes). This also lets Part 4 reuse these rules after it rewrites the destination MAC.

3) PART 4 - DISTRIBUTED LOAD BALANCER

3.1 Two tables:
	- Table 0 (LoadBalancer.table in loadbalancer.prop) - load balancer
	- Table 1 (L3Routing.table in loadbalancer.prop)    - shortest-path routing
Every packet starts in table 0. After any rewriting it is sent to table 1 with an OFInstructionGotoTable whose table number comes from L3Routing.getTable() (through the IL3Routing service).

3.2 Rules installed when a switch joins (switchAdded):
	- priority 2: tcp, nw_dst = <each virtual IP> -> CONTROLLER
	- priority 2: arp -> CONTROLLER
	- priority 1: match everything -> go to table 1

3.3 Handling packets sent to the controller (receive):
- ARP request for a virtual IP (handleArp): When a virtual IP is requested (handleArp), the controller generates an ARP response – "virtual IP is at virtual MAC" and forwards it out of the port on which the original request arrived. Real host ARP requests are dealt with by the ArpServer component.

- TCP SYN (SYN set, ACK not set) to a virtual IP (installConnectionRules): Two connection specific rules are added to the switch which received the TCP SYN. Both have a priority of 3 and time-out of 20 seconds. They are:
* client -> virtual IP: 
match  ipv4, tcp, src IP/port of client, dst = virtual IP/port
action set eth_dst = server MAC, set ip_dst = server IP,
go to table 1
* server -> client:
match  ipv4, tcp, src = server IP/port, dst = client IP/port
action set eth_src = virtual MAC, set ip_src = virtual IP,
go to table 1
As mentioned, priority 3 is higher than any ‘send to controller’ rules. Hence, after the initial packet, conenections do not return to the controller. Neither does the controller re-send the initial SYN – instead the client re-sends the SYN ~1 second later and this then conforms to the new rule.

Other TCP packets to virtual IP: This indicates that the connection has timed-out. The controller responds to the client with a TCP RST packet with source and destination IP addresses, MAC addresses and ports reversed. The sequence number used is equal to the client’s acknowledgement number. All other packets are ignored.

3.4 Configuration:
loadbalancer.prop defines two instances (unchanged from the starter code):
	- 10.0.100.1 (MAC 00:00:01:00:00:01) -> 10.0.0.2, 10.0.0.3
	- 10.0.110.1 (MAC 00:00:01:10:00:01) -> 10.0.0.4, 10.0.0.6

4. BUILD AND RUN

- Part 3 (in ~/openflow):
	ant
  	java -jar FloodlightWithApps.jar -cf shortestPathSwitching.prop
  	(second terminal) sudo ./run_mininet.py <topology>

- Part 4 (in ~/finalproject-part4-code/project3):
  	ant
  	java -jar FloodlightWithApps.jar -cf loadbalancer.prop
  	(second terminal) sudo ./run_mininet.py single,6
  	mininet> h1 curl 10.0.100.1

Always wait for "Listening for switch connections on ...:6633" before starting Mininet, and run "sudo mn -c" between Mininet runs.

Environment change for Part 4: project3 uses its own copy of floodlight-plus. Its module list:
- src/main/resources/META-INF/services/
- net.floodlightcontroller.core.module.IFloodlightModule was changed from the edu.brown modules to
  edu.wisc.cs.sdn.apps.util.ArpServer
  edu.wisc.cs.sdn.apps.l3routing.L3Routing
  edu.wisc.cs.sdn.apps.loadbalancer.LoadBalancer

5. ATTRIBUTION
- Provided starter code (Brown University / University of Wisconsin, via the course), used unchanged except for the Part 4 module list (see section 4)
- Provided skeletons that we completed: ShortestPathSwitching.java, L3Routing.java and LoadBalancer.java. In these files some starter code was present. The routing logic (computeNextHopPorts, installRulesForHost, removeRulesForHost, updateAllRoutes, buildMatchForHost, buildOutputInstructions and the To-Do sections of the event handlers) and the load-balancing logic (switchAdded rules, receive, handleArp, handleTcpToVirtualIP, installConnectionRules, buildRewriteInstructions, buildSendToControllerInstructions, sendTcpReset) were added for this project. L3Routing.java reuses the routing logic from ShortestPathSwitching.java.

6. TEAM CONTRIBUTIONS
* Anusha Thosar: Part 3 code
* Tanvi Patel: Part 4 code
* Nynitha Reddy: VM build setup & testing + documentation