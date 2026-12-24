# DBEvidence

第三章「智能代理驱动的多源证据融合的数据库漏洞复现要素识别方法」的 Python 原型。输入一个案例的本地文本资料，输出可追溯的结构化画像。项目只处理资料，不执行其中的代码、安装数据库或验证漏洞。两个 Demo 均为虚构样本，不计入实验结果。

## 快速运行

### 按 CVE 编号整理公告

安装下方依赖并填写项目根目录的 `.env` 后，使用 `python main.py --cve CVE-YYYY-NNNN`，将占位符替换为实际编号。CVE 入口默认使用模型，也兼容原来的 `--llm` 写法。

默认的 `full` 会依次执行三个阶段，输出到 `output/<CVE编号>/three-stage/<本次运行>/`。第一阶段分别读取 CVE List V5、NVD 和一级引用，使用 `prompts/knowledge.txt` 为每份材料生成中文概述 `overview` 和保留原语言的去噪正文 `details`。

第二阶段先使用 `prompts/modeling.txt`，按来源的 `details` 分别建图，再调用一次模型合图。节点的 `value` 保存事实，`role` 标明语义角色。合图用 `mapping` 指向子图，例如 `N5` 对应的 `E2.N3` 表示来源 E2 的第 3 个节点。

合图后，`reason` 使用 `prompts/reasoning.txt` 独立检查整张图中的直接矛盾和多节点联合矛盾。每组只含合图编号数组 `nodes` 和简短依据 `reason`。`conflicts` 记录模型判断为无法同时成立的命题组，`unresolved` 记录尚缺关键依据的疑点。该调用仅更新这两个数组，保留节点、关系和来源映射。共有 N 份材料时，第二阶段调用模型 N + 2 次。

第三阶段使用 `prompts/profile.txt`，通常调用模型一至两次。`analyze` 对照合图和画像结构检查争议与缺失，仅用各来源的 `overview` 选择相关文献。无需回查时直接生成画像。需要回查时只返回来源编号和问题，程序从第一阶段的 `knowledge.json` 取出选中来源的 `details`，由 `finalize` 结合合图统一核对并生成画像。归档 HTML 仅供人工核对，不作为回查输入。选中正文需能同时放入模型上下文，程序不分批或自动重试。

### 只运行第一阶段

下面的命令复用已有归档，调用配置的模型重新摘取原文，不联网采集，不构图，不生成画像。将示例路径换成已有运行目录即可。

```powershell
python main.py --cve CVE-2018-12453 --variant extract-only --from-run "output/CVE-2018-12453/extract-only/20261221T131508Z-61369a5a59"
```

结果写入 `output/<CVE编号>/extract-only/<本次运行>/intermediate/knowledge.json`。每个来源只有两个字符串。`overview` 用一至两句中文介绍材料。`details` 按原文顺序保留去噪后的正文。验证材料及实验过程只登记书目、章节名和非操作性报告现象。

每个可读的独立来源调用一次模型，输入是该来源 `E*.text.json` 中的全部文本块。程序直接保存模型返回的 JSON，不分批或自动修正内容。接口失败、响应截断或 JSON 解析错误记入 `evidence.json`，其他来源继续处理。重要引文可通过归档核对。复用旧版 `knowledge.json` 会沿用旧内容，重新生成去噪正文需要运行 `extract-only` 或 `full`。

### 结果目录

| 位置 | 内容 |
|---|---|
| `profile.json`、`profile.html` | 精简画像与离线阅读页 |
| `evidence_graph.html` | 可交互的合图和子图 |
| `evidence.json`、`evidence/` | 来源清单及原始文件，清单中的文件名相对运行目录 |
| `intermediate/knowledge.json` | 按来源编号索引的中文概述与去噪正文 |
| `intermediate/source_graphs/`、`intermediate/merged_graph.json` | 第二阶段生成的各来源子图及一致性分析前的合图 |
| `intermediate/evidence_graph.json` | 完成一致性分析的证据图，供第三阶段读取 |
| `logs/history.json`、`logs/responses/` | 第三阶段选源问题、实际读取的来源和各次模型响应正文 |

打开 `evidence_graph.html` 的“冲突”或“待核实”面板，点击组标题高亮相关节点，点击编号查看节点、子图来源和文献正文。第三阶段生成的 `profile.html` 中，N 编号可定位到合图节点，E 编号链接到归档文本。离线查看时不调用模型。

`profile.json` 的 `evidence` 用字段路径索引证据，如 `version.affected.0` 或 `configuration.0`，数组下标从 0 起算。单值未知时用 null，列表没有记录时用 []。空值不表示不存在相关要求。模型判断和引文可能有误，验证材料及步骤仅作书目和章节索引。

| CVE 运行选项 | 用途 |
|---|---|
| `--variant collect-only` | 仅联网归档，不调用模型 |
| `--variant extract-only` | 仅生成第一阶段来源概述和去噪正文 |
| `--variant model-only --from-run <目录>` | 复用第一阶段结果，执行逐来源建图、合图和一致性分析 |
| `--variant profile-only --from-run <目录>` | 复用第一阶段结果和图，仅执行第三阶段，回查使用已有的 `details` |
| `--variant resume-profile --from-run <目录>` | 复用第三阶段首次决策，已有选源结果时直接合并回查，无需回查时复用画像 |
| `--from-run <目录>` | 默认 full 从历史归档读取原文，重做三个阶段 |
| `--max-rounds N` | CVE 画像默认允许一次合并回查。任意正数均开启，0 表示重新只读图生成画像 |

`--from-run` 指向某次运行的根目录，兼容旧版平铺目录。下例只生成新画像，旧版摘要的文字保留，旧图的节点编号、关系及成员映射沿用原结果。要重新提取和构图，可使用 full 读取同一归档。历史目录不会被覆盖，复用快照不访问原来源网站，模型任务仍会调用配置的接口。

```powershell
python main.py --cve CVE-2018-12453 --variant profile-only --from-run "output/CVE-2018-12453/two-stage/20261221T095126Z-6fa23f79ee"
```

模型接口使用 `response_format={"type":"json_object"}`。第三阶段每次只发送当前模式所需的提示段落，在解析前保存模型正文。续跑复用新版选源结果时，新响应从 002 开始。续跑旧版未完成的初稿时，模型参考原有问题重新选源。

两个入口的直接引用按页面地址去重。`content_scope` 记录实际取材范围。`article` 表示公告、发行说明或文档正文，`commit_message` 表示提交说明，`page_summary` 表示页面标题和发布者摘要。每种来源均可填写由其文字直接支持的大类。正文中的链接不再访问。

对静态 HTML 文档，程序将完整页面解码后写入 `E*.text.json` 的 `body`，保留标签、属性、样式和脚本。复用快照时仅在重做第一阶段的情况下从原始 HTML 重新生成该输入，其他模式直接复制归档以保留离线链接。只在浏览器执行脚本后出现的文字不在静态快照内。纯文本公告整份读取。每份清单的 `text_chars` 表示文本长度，`llm_text_chars` 表示第一阶段成功取得模型结果时提交的正文字符数。

单独执行第一阶段的输出在 `output/<CVE编号>/extract-only/<本次运行>/`。来源访问或处理失败会记入 `evidence.json`。单独执行第二阶段的输出在 `output/<CVE编号>/model-only/<本次运行>/`。重跑会创建新目录，原有结果不被覆盖。

### 安装依赖和本地案例

建议 Python 3.10 及以上。进入解压后的 DBEvidence 目录。在 Windows PowerShell 中可用以下命令创建独立环境。无需激活环境。

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py
.\.venv\Scripts\python.exe -m unittest discover -v
```

以下示例中的 `python` 指安装了依赖的解释器。若未激活上面的虚拟环境，将它替换为 `.\.venv\Scripts\python.exe`。Linux 和 macOS 可使用 `.venv/bin/python`。

```shell
python main.py DEMO-001
python main.py DEMO-001 --variant no-retrieval
python main.py DEMO-002
python main.py --all --data data --output output
```

默认运行离线示例，不需要 API 密钥。压缩包内保留了上述两个案例的输出，便于直接查阅。运行同一案例、模式和实验组会覆盖其上一次结果。若要留存多次运行，使用不同的 `--output`。

## 查看第一组结果

打开 `output/DEMO-001/offline/full/history.json`。第一轮 E1 提供版本范围，E2 记录测试时开启 A，E3 说明开启 A 合法。此时必要性仍待确认。代理在第二轮选择 E4，它直接说明 5.0.2 要求开启 A。画像中 `observed`、`allowed`、`required` 三条记录分别保留各自的证据角色。只有 `required` 表示已确认的配置要求。

| 案例与模式 | 预期终止原因 | 未决问题 |
|---|---|---|
| DEMO-001，full | resolved | 0 |
| DEMO-001，no-retrieval | retrieval_disabled | 1，A 的必要性 |
| DEMO-002，full | sources_exhausted | 2，开启和关闭 A 两条陈述彼此冲突 |

`resolved` 只表示原型所检查的问题已解决，不代表实际复现成功。查看冲突时，按 `unresolved_items[].candidate` 回查 `candidates.json` 中的编号，再根据 `evidence` 和 `line` 定位原文。

![DEMO-001 证据图](output/DEMO-001/offline/full/evidence_graph.png)

## 如何接入资料

每个案例独占一个目录，例如 `data/DEMO-001/`。可直接复制该目录调整。UTF-8 的 `metadata.json` 只放清单，资料正文另存为文件。

```json
{
  "id": "DEMO-001",
  "sources": [
    {"id": "E1", "file": "advisory.txt", "type": "advisory"},
    {"id": "E2", "file": "report.txt", "type": "report"},
    {"id": "E3", "file": "documentation.txt", "type": "documentation"},
    {"id": "E4", "file": "supplement.txt", "type": "supplement", "initial": false, "topics": ["A"]}
  ]
}
```

- 使用 E1、E2 等唯一编号。C1、C2 等编号留给候选记录。正文路径相对案例目录。
- 默认首轮读取。`initial: false` 表示可补充的来源。离线选择器按 `topics` 与未决字段名的交集大小排序。每轮只读一份新增资料，默认最多补充三轮，可用 `--max-rounds 1` 修改。
- 若新文档明确替代一份旧文档的全部内容，在新条目写 `"supersedes": ["E2"]`。原文和历史候选仍可追溯。局部修订不要标记为全文替代。
- 未给 sources 时，按文件名前缀识别 nvd、advisory、report、poc、patch、regression、documentation、supplement。读取 .txt、.md、.json、.diff。仅 supplement 默认留作补充来源。
- 未实现在线爬取。外部资料先保存到本地，再列入清单。批量模式遍历一级子目录，使用同一数据快照便于比较不同实验组。

### 离线输入

离线提取器支持示例中的固定中文句式，也可读取预先标注的 JSON。任意自然语言、原始 NVD JSON 或补丁不会自动转换为完整画像。未匹配的文本保留在 evidence.json，不会凭空产生候选。自由文本可使用下方模型模式。

```json
{
  "text": "版本 5.0.2 测试时参数 A 开启。",
  "claims": [
    {
      "field": "configuration",
      "key": "A",
      "value": true,
      "version": "5.0.2",
      "role": "observed",
      "quote": "版本 5.0.2 测试时参数 A 开启"
    }
  ]
}
```

字段名与第三章画像一致。版本 key 使用 product、affected_version、tested_version、fixed_version。受影响区间采用 `>=5.0.0,<=5.0.3` 等数值版本约束。配置角色还可使用 introduced 表示引入版本。可附 product、branch、scope、version 限定适用范围。depends_on 和 after 使用本案例内可区分的要素 key 数组。步骤仅记录原有阶段名、顺序或资料索引。复杂发行版版本、预发布版本和缺乏依据的冲突应人工复核。

### 模型输入

在项目根目录的 `.env` 填入服务商提供的三个值。若通过版本库取得项目，可先将 `.env.example` 复制为 `.env`。`.env` 已列入 Git 忽略规则，已有环境变量优先。使用 `--llm` 时程序读取配置并检查缺项。

```dotenv
LLM_BASE_URL=https://your-provider.example/v1
LLM_MODEL=你的模型名
LLM_API_KEY=你的密钥
```

CVE 编号模式将字段清单及单份来源的正文发送给模型。本地文本模式使用 `--llm` 时发送选中的资料。也可在 PowerShell 中为当前会话设置这三项。

```powershell
$env:LLM_BASE_URL = "https://your-provider.example/v1"
$env:LLM_MODEL = "your-model"
$env:LLM_API_KEY = "your-key"
python main.py DEMO-001 --llm
```

基础地址后自动附加 `/chat/completions`。模型需要能按提示返回 JSON 对象。长文档请事先按章节拆分。接口失败、引用不存在或格式错误会直接报错，便于定位问题。没有自动切换模型、重试或生成替代数据。

## 实验组与实现

| --variant | 处理方式 |
|---|---|
| full | 依次提取、更新证据图、校验、按需补充检索 |
| no-source | 取消抽取提示词中的来源侧重点，需 --llm |
| no-graph | 跳过建图，直接按记录校验并融合，图文件标记为停用 |
| no-rules | 跳过确定性约束校验，仍保留图中显式冲突及角色区分 |
| no-retrieval | 仅使用初始资料 |
| direct | 初始资料一次提交模型，直接映射其记录到画像，需 --llm |

例如 `python main.py --llm --variant no-source --all`。每次选择一个实验组。进行论文消融比较时各组应使用相同的模型、数据和预算，离线样例仅用于检查程序。模型响应的格式和调度已通过模拟测试，真实模型的提取质量需要另行评估。

| 代码 | 职责 |
|---|---|
| main.py、config.py | 命令行、实验组、批量输入和输出 |
| agent.py | 维护证据、候选、图、未决问题和检索历史 |
| collector.py、extractor.py | 读取资料、相同文本去重、候选提取和原文定位 |
| graph.py | NetworkX 有向多重图、关系增量更新与 PNG 绘制 |
| fusion.py | 版本、参数、冲突、依赖与时序校验，语义复核和画像组装 |
| modeling.py、evidence_graph.html | CVE 逐来源构图、合图、全局一致性分析、离线交互视图 |
| profiling.py、profile.html | CVE 模型生成画像、按需核对第一阶段正文、离线画像视图 |
| llm.py、prompts/ | 兼容接口、任务提示词和直接抽取基线 |

每次补读只抽取新资料并增加关联边。为简化实现，每轮对当前生效的记录重新执行规则校验。模型的语义复核可将缺乏依据的结论降级，不直接覆盖已判定的规则冲突。只有明确的新增依据或勘误才能改变相应判断。模型返回的引文会核对是否存在，语义真实性仍需抽查。

## 输出

目录为 `output/<案例目录名>/<offline 或 llm>/<实验组>/`。同一文件夹内有七个文件。

| 文件 | 内容 |
|---|---|
| evidence.json | 已访问的原始资料、来源、重复关系 |
| candidates.json | 候选编号、角色、引文和行号 |
| evidence_graph.json | 当前节点与有向关系的完整列表 |
| evidence_graph.png | 来源、候选和邻接关系简图，长标签省略，完整信息见 JSON |
| validation.json | 候选状态和判断理由 |
| profile.json | 六类要素、证据索引、未决问题及终止原因 |
| history.json | 每轮选取依据、新增候选和当轮缺口 |

中文图优先选用微软雅黑、苹方或 Noto Sans CJK。Linux 环境若中文显示为方框，可安装 Noto CJK 字体。
