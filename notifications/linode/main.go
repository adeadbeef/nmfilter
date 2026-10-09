package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// see https://techdocs.akamai.com/linode-api/reference/put-firewall-rules
const MAX_IPS_PER_RULE = 255
const MAX_RULES_PER_FIREWALL = 25

const FIREWALL_RULE_LABEL_PREFIX = "nmfilter-"

type LinodeFirewallRule struct {
	Protocol  string `json:"protocol"`
	Addresses struct {
		Ipv4 []string `json:"ipv4"`
	} `json:"addresses"`
	Action string `json:"action"`
	Label  string `json:"label"`
	Ports  string `json:"ports"`
}

type LinodeFirewall struct {
	Id    int64 `json:"id"`
	Rules struct {
		Inbound  []LinodeFirewallRule `json:"inbound"`
		Outbound []LinodeFirewallRule `json:"outbound"`
	} `json:"rules"`
}

type LinodeFirewallList struct {
	Data []LinodeFirewall `json:"data"`
}

type Linode struct {
	ApiKey string
}

func (ln *Linode) FindFirewall(label string) (*LinodeFirewall, error) {
	url := "https://api.linode.com/v4/networking/firewalls"

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Add("x-filter", fmt.Sprintf("{ \"label\": \"%s\" }", label))
	req.Header.Add("accept", "application/json")
	req.Header.Add("authorization", fmt.Sprintf("Bearer %s", ln.ApiKey))

	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	if res.StatusCode != 200 {
		return nil, fmt.Errorf("request to list firewalls failed with status %d", res.StatusCode)
	}

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, err
	}

	var list LinodeFirewallList

	err = json.Unmarshal(body, &list)
	if err != nil {
		return nil, err
	}

	if len(list.Data) == 0 {
		return nil, fmt.Errorf("no firewall group found with label: %s", label)
	}

	return &list.Data[0], nil
}

func (ln *Linode) UpdateFirewallRules(firewall *LinodeFirewall) error {
	url := "https://api.linode.com/v4/networking/firewalls/%d/rules"

	payload, err := json.Marshal(firewall.Rules)
	if err != nil {
		return err
	}

	req, err := http.NewRequest("PUT", fmt.Sprintf(url, firewall.Id), bytes.NewReader(payload))
	if err != nil {
		return err
	}

	req.Header.Add("content-type", "application/json")
	req.Header.Add("authorization", fmt.Sprintf("Bearer %s", ln.ApiKey))

	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()

	if res.StatusCode == 200 {
		return nil
	}

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}

	return fmt.Errorf("request to update firewall rules failed with status: %d, body: %s", res.StatusCode, string(body))
}

func main() {
	var firewallName string
	var protocol string
	var ports string
	var sockPath string
	var banDuration int64

	flag.StringVar(&firewallName, "firewall", "", "required. existing firewall label")
	flag.StringVar(&protocol, "protocol", "TCP", "one of: TCP, UDP, ICMP, IPENCAP")
	flag.StringVar(&ports, "ports", "", "required. ports blocked by ips received from nmfilter")
	flag.StringVar(&sockPath, "sock", "", "required. nmfilter unix socket path")
	flag.Int64Var(&banDuration, "ban-secs", 60*60, "how long to keep an abusive ip address")

	flag.Parse()

	if len(firewallName) == 0 || len(sockPath) == 0 || len(ports) == 0 {
		flag.Usage()
		os.Exit(1)
	}

	apiKey, ok := os.LookupEnv("LINODE_API_KEY")
	if !ok {
		fmt.Printf("[error] missing LINODE_API_KEY env var")
		os.Exit(1)
	}

	api := &Linode{
		ApiKey: apiKey,
	}

	firewall, err := api.FindFirewall(firewallName)
	if err != nil {
		log.Fatalf("%v", err)
	}

	blockedIps := map[netip.Addr]int64{}

	var ourRules []*LinodeFirewallRule
	var theirRules []*LinodeFirewallRule

	now := time.Now().Unix()

	for _, rule := range firewall.Rules.Inbound {
		if strings.HasPrefix(rule.Label, FIREWALL_RULE_LABEL_PREFIX) {
			idx := strings.Index(rule.Label, FIREWALL_RULE_LABEL_PREFIX)
			if idx == -1 {
				theirRules = append(theirRules, &rule)
				log.Printf("[warn] malformed rule label: %s", rule.Label)
				continue
			}

			_, err = strconv.Atoi(rule.Label[len(FIREWALL_RULE_LABEL_PREFIX):])
			if err != nil {
				theirRules = append(theirRules, &rule)
				log.Printf("[warn] malformed rule label, expected trailing number: %s", rule.Label)
				continue
			}

			for _, addr := range rule.Addresses.Ipv4 {
				ip, err := netip.ParseAddr(strings.Split(addr, "/")[0])
				if err != nil {
					log.Printf("invalid ip from firewall rule: %s", addr)
				} else {
					blockedIps[ip] = now
				}
			}

			ourRules = append(ourRules, &rule)
		} else {
			theirRules = append(theirRules, &rule)
		}
	}

	maxRulesPerFirewall := MAX_RULES_PER_FIREWALL - (len(theirRules) + len(firewall.Rules.Outbound))

	if maxRulesPerFirewall < 1 {
		log.Fatalln("no available space for inbound rules")
	}

	maxIpsAtAnyGivenTime := maxRulesPerFirewall * MAX_IPS_PER_RULE

	conn, err := net.Dial("unix", sockPath)
	if err != nil {
		log.Fatalf("%v", err)
	}
	defer conn.Close()

	fmt.Println("connected")

	messages := make(chan net.IP, 4096)

	go func() {
		buf := make([]byte, 4096)

		for {
			n, err := conn.Read(buf)

			if err != nil {
				close(messages)
				return
			}

			// we should receive one or many 4 bytes (uint32_t) addresses
			if n%4 == 0 {
				for i := 0; i < n; i += 4 {
					messages <- net.IP(buf[i : i+4])
				}
			}
		}
	}()

	// make firewall a reusable template
	firewall.Rules.Inbound = []LinodeFirewallRule{}

	t := time.NewTicker(time.Second)
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGINT, syscall.SIGTERM)

	hasChanges := false

	for {
		select {
		case <-c:
			log.Println("exiting")
			return

		case ip, ok := <-messages:
			if !ok {
				fmt.Println("disconnected")
				return
			}

			addr, ok := netip.AddrFromSlice(ip)
			if !ok {
				log.Printf("invalid ip received from nmfilter: %s\n", ip.String())
			} else {
				_, ok = blockedIps[addr]
				if !ok {
					if len(blockedIps) == maxIpsAtAnyGivenTime {
						var oldestTs int64
						var oldestIp netip.Addr

						now := time.Now().Unix()
						oldestTs = -1

						for ip, ts := range blockedIps {
							if now-ts > oldestTs {
								oldestIp = ip
								oldestTs = ts
							}
						}

						delete(blockedIps, oldestIp)
					}

					hasChanges = true
				}

				blockedIps[addr] = time.Now().Unix()
			}
		case <-t.C:
			now := time.Now().Unix()
			for ip, ts := range blockedIps {
				if now-ts > banDuration {
					delete(blockedIps, ip)
					hasChanges = true
				}
			}

			if !hasChanges {
				continue
			}

			sb := strings.Builder{}

			newFirewall := *firewall
			ruleNum := 0
			addrNum := 0

			curRule := LinodeFirewallRule{}
			curRule.Action = "DROP"
			curRule.Protocol = protocol
			curRule.Ports = ports

			sb.WriteString(FIREWALL_RULE_LABEL_PREFIX)
			sb.WriteString(strconv.Itoa(ruleNum))
			curRule.Label = sb.String()
			sb.Reset()

			for ip := range blockedIps {
				if addrNum > MAX_IPS_PER_RULE-1 {
					ruleNum++
					newFirewall.Rules.Inbound = append(newFirewall.Rules.Inbound, curRule)
					curRule = LinodeFirewallRule{}
					curRule.Action = "DROP"
					curRule.Protocol = protocol
					curRule.Ports = ports
					sb.WriteString(FIREWALL_RULE_LABEL_PREFIX)
					sb.WriteString(strconv.Itoa(ruleNum))
					curRule.Label = sb.String()
					sb.Reset()
					addrNum = 0
				}

				if ruleNum > maxRulesPerFirewall-1 {
					log.Printf("reached maximum numbers of rules per firewall, nothing we can do...\n")
					break
				}

				sb.WriteString(ip.String())
				sb.WriteString("/32")
				curRule.Addresses.Ipv4 = append(curRule.Addresses.Ipv4, sb.String())
				sb.Reset()

				addrNum++
			}

			if len(curRule.Addresses.Ipv4) > 0 {
				newFirewall.Rules.Inbound = append(newFirewall.Rules.Inbound, curRule)
			}

			for _, rule := range theirRules {
				newFirewall.Rules.Inbound = append(newFirewall.Rules.Inbound, *rule)
			}

			if err = api.UpdateFirewallRules(&newFirewall); err != nil {
				fmt.Printf("%v\n", err)
				hasChanges = true
			} else {
				hasChanges = false
			}
		}
	}
}
