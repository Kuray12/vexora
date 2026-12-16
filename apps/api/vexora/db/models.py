"""Import every model so ``Base.metadata`` is complete (Alembic, tests)."""

from vexora.ai_intelligence.copilot.models import (
    CopilotAgentProfile,
    CopilotConversation,
    CopilotMessage,
)
from vexora.ai_intelligence.copilot.tasks import AgentTask, AgentTaskRun
from vexora.ai_intelligence.knowledge.models import KnowledgeChunk, KnowledgeDoc
from vexora.ai_intelligence.llm.models import AIInvocation, AIProvider
from vexora.ai_intelligence.orchestration.models import (
    AgentDefinition,
    OrchestrationEvent,
    OrchestrationRun,
    OrchestrationStep,
    ScheduledOperation,
    ScheduledOperationExecution,
    WorkerHeartbeat,
)
from vexora.ai_intelligence.skills.models import Skill, SkillRun, TrustedPublisher
from vexora.automation.response.feed.models import BlocklistEntry, BlocklistFeed
from vexora.automation.response.models import Playbook, PlaybookRun, ResponseAction
from vexora.core.archive import RetentionArchive
from vexora.core.audit.models import AuditLog
from vexora.core.identity.models import (
    IdentityProvider,
    MfaRecoveryCode,
    PasswordResetToken,
    Session,
    User,
    UserIdentity,
)
from vexora.core.rbac.models import Permission, Role, RolePermission, UserRole
from vexora.core.settings.models import SystemSetting
from vexora.db.base import Base
from vexora.integrations.connectors.models import Connector, ConnectorSyncJob
from vexora.integrations.notify.models import NotificationChannel, NotificationDelivery
from vexora.integrations.storage.models import StoredObject
from vexora.integrations.syslog.models import SyslogMessage
from vexora.reporting.dashboard.models import DashboardLayout
from vexora.reporting.reports.models import Report
from vexora.soc_operations.alerts.models import Alert
from vexora.soc_operations.assets.models import Asset
from vexora.soc_operations.correlation.models import AlertEntity, Entity
from vexora.soc_operations.incidents.models import (
    Incident,
    IncidentEntry,
    IncidentEvidence,
    IncidentLink,
    IncidentTask,
)
from vexora.soc_operations.investigations.models import (
    Investigation,
    InvestigationAlert,
    InvestigationAnalysis,
    InvestigationEntry,
)
from vexora.soc_operations.triage.models import TriagePattern
from vexora.threat_intelligence.brand.models import BrandLookalike, BrandMonitor
from vexora.threat_intelligence.detection.models import (
    AnalyticBaseline,
    AnalyticRule,
    DetectionHit,
    DetectionRule,
    DetectionRuleVersion,
    DetectionRun,
    SigmaLibraryRule,
    TuningSuggestion,
)
from vexora.threat_intelligence.hunting.models import HuntRun, SavedHunt
from vexora.threat_intelligence.news.models import NewsItem
from vexora.threat_intelligence.threat_intel.models import (
    ActorRelation,
    AttackTechnique,
    CveIntel,
    Indicator,
    IndicatorActor,
    IpReputation,
    ThreatActor,
    VirusTotalReport,
)
from vexora.threat_intelligence.vulnerabilities.models import VulnerabilityFinding

__all__ = [
    "AIInvocation",
    "AIProvider",
    "ActorRelation",
    "AgentDefinition",
    "AgentTask",
    "AgentTaskRun",
    "Alert",
    "AlertEntity",
    "AnalyticBaseline",
    "AnalyticRule",
    "Asset",
    "AttackTechnique",
    "AuditLog",
    "Base",
    "BlocklistEntry",
    "BlocklistFeed",
    "BrandLookalike",
    "BrandMonitor",
    "Connector",
    "ConnectorSyncJob",
    "CopilotAgentProfile",
    "CopilotConversation",
    "CopilotMessage",
    "CveIntel",
    "DashboardLayout",
    "DetectionHit",
    "DetectionRule",
    "DetectionRuleVersion",
    "DetectionRun",
    "Entity",
    "HuntRun",
    "IdentityProvider",
    "Incident",
    "IncidentEntry",
    "IncidentEvidence",
    "IncidentLink",
    "IncidentTask",
    "Indicator",
    "IndicatorActor",
    "Investigation",
    "InvestigationAlert",
    "InvestigationAnalysis",
    "InvestigationEntry",
    "IpReputation",
    "KnowledgeChunk",
    "KnowledgeDoc",
    "MfaRecoveryCode",
    "NewsItem",
    "NotificationChannel",
    "NotificationDelivery",
    "OrchestrationEvent",
    "OrchestrationRun",
    "OrchestrationStep",
    "PasswordResetToken",
    "Permission",
    "Playbook",
    "PlaybookRun",
    "Report",
    "ResponseAction",
    "RetentionArchive",
    "Role",
    "RolePermission",
    "SavedHunt",
    "ScheduledOperation",
    "ScheduledOperationExecution",
    "Session",
    "SigmaLibraryRule",
    "Skill",
    "SkillRun",
    "StoredObject",
    "SyslogMessage",
    "SystemSetting",
    "ThreatActor",
    "TriagePattern",
    "TrustedPublisher",
    "TuningSuggestion",
    "User",
    "UserIdentity",
    "UserRole",
    "VirusTotalReport",
    "VulnerabilityFinding",
    "WorkerHeartbeat",
]
