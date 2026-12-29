# rules4proxy

网站分流、广告过滤和恶意域名规则。公开只读订阅。GitHub Actions 每天 UTC 02:23 和 14:23 尝试更新，任务可能排队。规则只描述匹配条件，出口及拒绝动作由使用者决定。

- [八组网站合并版](data/all.yaml)包含 YouTube、Google、TikTok、GitHub、Meta、ChatGPT、Telegram、Wikipedia。单组文件名依次为 youtube、google、tiktok、github、meta、openai、telegram、wikipedia。
- [广告](data/ads.yaml)和[恶意域名](data/security.yaml)独立使用，需指定拒绝动作并置于普通分流前。请先小范围测试。可能误拦，无法可靠去除同域视频插播广告。
- [共享依赖](data/optional.yaml)按需启用。上述三个附加组均不在合并版内。
- [服务端 JSON](data/websites.json)与[清单及 SHA-256](data/manifest.json)来自同一提交。建议订阅客户端先确定 main 的提交号，再按该提交读取两个文件。服务器只需匿名 HTTPS GET，切勿在此仓库提交账号、节点或日志。

## 操作

仓库 Actions → Update proxy rules → Run workflow，选择 main。update 立即更新并恢复定时执行。rollback 读取上一个数据版本，追加恢复提交并写入 PAUSED，避免定时任务覆盖。没有更早的不同数据版本时回退失败并保留当前数据。更新中任一步失败不会推送半成品。出现上游结构变化时检查失败步骤，修复后手动 update。需开启 Actions 并允许工作流写入本仓库。GitHub 可能暂停长期不活跃公开仓库的定时任务，请检查最近运行时间。

本地使用 Python 3.10+、Git 和系统 CA，运行 `python3 -B sync.py` 后执行 `python3 -B -m unittest -v`。可用 --local 指向已有上游检出及源文件进行离线测试。执行方仅将数据提交到 main，历史由 Git 保存。

## 来源

- [V2Fly](https://github.com/v2fly/domain-list-community) 网站和 category-ads，保留[许可](LICENSE.v2fly)。Google 与 YouTube 分组拆分，补充公开访问时观测的字体、登录、图片和 API 域名。可选第三方依赖单独维护在 inputs。
- [URLhaus Filter](https://gitlab.com/malware-filter/urlhaus-filter) 的 [恶意域名清单](https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains.txt)，按完整域名匹配。来源 [abuse.ch URLhaus](https://urlhaus.abuse.ch/)，参见[许可](LICENSE.urlhaus-filter)。不要访问列表中的恶意站点。
- [Telegram](https://core.telegram.org/resources/cidr.txt)、[Google Meet 媒体](https://knowledge.workspace.google.com/admin/meet/prepare-your-network-for-meet-meetings-and-live-streams)、[OpenAI Voice](https://openai.com/chatgpt-voice.json)、[GitHub Meta](https://api.github.com/meta) 的 git、web、api。排除共享 Actions 运行器。IP 规则不识别进程和端口，可能匹配复用地址。

## 可选域名过滤

- [基础广告](data/ads.yaml) 使用 V2Fly category-ads。
- [增强广告与跟踪](data/ads_plus.yaml) 合并 category-ads-all 和 category-ads-and-telemetry，包含更多跟踪与统计服务，可能影响登录、诊断和页面功能。
- [18+ 成人内容](data/adult.yaml) 使用 V2Fly category-porn，覆盖完整域名、后缀和域名正则。按域名过滤不能判断用户年龄，也无法区分同一域名里的不同页面。

上述清单与恶意域名组只接收域名匹配规则，没有 IP 段，均独立于普通网站合并版。需要过滤时建立单独的拒绝规则，放在普通分流之前。
