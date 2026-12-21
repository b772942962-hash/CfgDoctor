# CfgDoctor 演示走查（约 5 分钟）

一键运行全部步骤（每步自动校验退出码与关键结论，结论变了脚本会报错，
不会演示过期行为）：

```bash
sh examples/demo.sh
```

下面是逐步讲稿：每步先说「这一步证明什么」，再跑命令。所有示例都在
`examples/` 下，不需要准备额外文件。命令里的 `cfgdoctor` 可替换为
`moon run cmd/main --target native --`。

## 1. 诊断：不是只报对错，每条问题带行号和修复（1 分钟）

```bash
cfgdoctor examples/broken.cfg   # exit 1，7 个问题
cfgdoctor examples/clean.cfg    # exit 0
```

讲：接口 shutdown 却配了地址、重复 IP、下一跳不可达、ACL 条目被前面的
deny 遮蔽……每条都指到具体行并给出可粘贴的修复。注意下一跳检查是递归
解析的：合法的递归静态路由（下一跳靠另一条静态路由到达）不会误报，
只有死胡同和成环才报——这是初审反馈后专门修的。

## 2. 可达性模拟：回答「这个包到底通不通、死在哪」（1 分钟）

```bash
cfgdoctor reach examples/reachability.cfg --from 192.168.1.50 --to 198.51.100.10 --proto tcp --dport 443  # reachable
cfgdoctor reach examples/reachability.cfg --from 192.168.1.50 --to 198.51.100.66 --proto tcp --dport 443  # blocked-by-acl
cfgdoctor reach examples/reachability.cfg --from 192.168.1.50 --to 8.8.8.8                                  # no-route
```

讲：它真的建路由表（shutdown 接口不装表）、做最长前缀匹配、递归解析
下一跳、按 first-match + 隐式 deny 评估入/出 ACL，trace 每一步都引用
配置行号。同一份配置，三个目的地三种结论。

## 3. 多设备路径：单设备看不到的 transit ACL（1 分钟）

```bash
cfgdoctor path examples/path-r1.cfg examples/path-r2.cfg examples/path-r3.cfg \
  --from 192.168.1.50 --to 192.168.3.50 --proto tcp --dport 443 --return  # delivered，对称
cfgdoctor path examples/path-r1.cfg --from 192.168.1.50 --to 192.168.3.50 --proto tcp --dport 443
# unknown-nexthop：拓扑不全时明说，不猜
```

讲：按下一跳地址归属在设备间交接，中间设备 R2 的入方向 ACL 会被评估
——单设备模拟结构上看不到它。`--return` 再验回程：单向通、回程死、
路径不对称都会单独报。

每台设备用的是完整路由表，包括从其它配置学到的 OSPF/BGP 路由：

```bash
cfgdoctor path examples/ospf-r1.cfg examples/ospf-r2.cfg examples/ospf-r3.cfg \
  --from 192.168.1.50 --to 192.168.3.50 --proto tcp --dport 443 --return  # delivered
cfgdoctor path examples/bgp-r1.cfg examples/bgp-r2.cfg \
  --from 192.168.1.50 --to 192.168.2.50 --proto tcp --dport 443 --return  # delivered
```

讲：这两个拓扑里一条静态路由都没有。OSPF 三台跑 SPF（同 area 才建
邻接、cost 1/链路），trace 里能看到学到的路由
`ospf 192.168.3.0/24 via 10.0.12.2 [area 0.0.0.0 cost 3]`；BGP 两台
互指建会话、各自宣告 LAN，trace 显示
`ebgp 192.168.2.0/24 via 10.0.12.2 [AS 65002]`。把 R3 的 area 改成 1，
第一条命令立刻变 no-route——拓扑检查报的 area 不一致，在这里能看到
它实际的转发后果。选路按 IOS 规则：最长前缀 → 管理距离（直连 0、
静态 1、eBGP 20、OSPF 110、iBGP 200）→ metric。

## 4. 语义 diff：文本看着没问题，流量已经死了（1 分钟）

```bash
cfgdoctor diff examples/diff-before.cfg examples/diff-after.cfg  # exit 1，回归
```

讲：这次变更把默认路由切到备份链路（path-changed，正常），但顺手加的
`deny tcp any any eq 443` 让 HTTPS 探针流量 lost。diff 对比四层：结构
变更、路由表装/撤、问题 introduced/resolved、探针流量 gained/lost，
退出码可直接做 CI 门禁。

## 5. 跨设备一致性：单独都干净，合起来对不上（30 秒）

```bash
cfgdoctor examples/topology-r1.cfg                              # no issues
cfgdoctor topology examples/topology-r1.cfg examples/topology-r2.cfg  # exit 1
```

讲：共享链路两端 OSPF area 不一致（0.0.0.0 vs 0.0.0.1，邻接永远建不
起来）、BGP 邻居没有互指——这类错误任何单文件检查都看不见。

## 6. 拓扑级 diff：一行 area 改动，全网流量陪葬（30 秒）

```bash
cfgdoctor topodiff examples/topodiff-before examples/topodiff-after  # exit 1
```

讲：两个快照之间唯一的改动是 R3 的 OSPF area 0→1。R3 单独诊断干净、
单设备 diff 也无害，但 topodiff 把探针流量在两个快照上各跑一遍：
R2-R3 邻接断、R1 学到的 192.168.3.0/24 被撤销、4 条 LAN 间探针全
lost——变更窗口上线前就能在 CI 里拦住。改道不丢包（如删冗余直连
链路）报 path-changed，不算回归。

## 7. 单链路/单设备故障韧性：冗余是真的还是画的（30 秒）

```bash
cfgdoctor resilience examples/resilience-r1.cfg examples/resilience-r2.cfg examples/resilience-r3.cfg  # exit 0
cfgdoctor resilience examples/ospf-r1.cfg examples/ospf-r2.cfg examples/ospf-r3.cfg                    # exit 1
```

讲：逐条把共享链路两端 shutdown、重建全表（含 OSPF/BGP 学到的路由）、
把完好拓扑下已通的探针流量全部重跑。三角拓扑每条链路断了都经第三台
改道（rerouted），判 RESILIENT；线性链两条链路都是单点故障（CRITICAL），
exit 1。备份路径存在但被 transit ACL 挡住的流量算 lost 不算 rerouted；
完好时就不通的流量不会赖到链路头上，没有已通探针时判 INCONCLUSIVE
而不是假装韧性。加 `--devices` 再逐台移除设备：死掉的盒子带走自己
独占的 LAN 是预期损失（attached-lost，单独列出），只有过境流量
（别的设备 LAN 之间）跟着死才判设备 CRITICAL——三角拓扑没有设备
是单点，线性链的中间路由器是。

## 8. Agent 修复闭环：义务只能被复验关闭，不能自称完成（1 分钟）

```bash
cfgdoctor --agent examples/broken.cfg   # JSON：7 条义务，5 条可自动修，2 条需决策
cfgdoctor --fix examples/broken.cfg > fixed.cfg   # 只修确定的，其余列 unresolved
cfgdoctor --agent fixed.cfg             # 复验：剩 2 条，0 条可自动修
```

讲：这是给 LLM/agent 的接口——每个问题变成一条义务（blocking/advisory、
auto_repair/decision、决策缺什么外部信息）。`--fix` 只做配置自身能确定
的修复；掩码该是多少、下一跳该指哪这类需要地址规划/拓扑知识的，明确
留给人或模型决策，绝不猜一个 /24 填上。义务关闭的唯一方式是新一轮
`--agent` 不再报告它，agent 不能靠自称完成来关义务。

## 收尾一句话

CfgDoctor 不是规则枚举器，而是配置验证引擎：诊断（35 条规则）、转发
模拟（单设备 reach + 多设备 path + 回程，含 OSPF/BGP 学到的路由）、
语义 diff、跨设备一致性、拓扑级 diff、单链路故障韧性扫描，最后以义务清单的形式成为
LLM 修配置的确定性验证层。131 个测试全过，`sh examples/demo.sh` 可一键复现以上
全部结论。
