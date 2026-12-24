"""实验开关和画像字段。"""

from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent
KNOWLEDGE_FIELDS = {
    "vulnerability": "漏洞基本信息",
    "asset": "目标资产",
    "environment": "基础环境",
    "configuration": "配置条件",
    "initial_state": "初始状态",
    "preconditions": "前置条件",
    "poc_materials": "验证材料",
    "reproduction_procedure": "复现实验记录",
    "expected_results": "预期结果",
    "remediation": "修复与对照信息",
}
FIELDS = (
    "base_environment",
    "configuration",
    "initial_state",
    "trigger_conditions",
    "reproduction_steps",
    "expected_results",
)
VARIANTS = ("full", "no-source", "no-graph", "no-rules", "no-retrieval", "direct")


@dataclass
class Config:
    variant: str = "full"
    max_rounds: int = 3  # 仅计算补充检索，不含初始轮
    llm: bool = False

    def enabled(self, feature):
        return self.variant not in ("direct", "no-" + feature)
