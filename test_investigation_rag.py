"""L5.2: knowledge passages in the model context. Fake model, fake knowledge base."""

from pathlib import Path

from investigation.actions import OfflineExecutor
from investigation.graph import build_graph, knowledge_query
from investigation.knowledge import KnowledgeHit
from investigation.llm import Hypothesis, ModelAnswer, ModelError, ModelProposal
from soc_models import AlertEnvelope

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "alert.json"
ALERT = AlertEnvelope.model_validate_json(FIXTURE.read_text(encoding="utf-8-sig")).model_dump(mode="json")

HITS = [
    KnowledgeHit(chunk_id="RB-PS-001#2", title="Runbook", kind="runbook", source="docs/runbook",
                 text="Never execute a decoded payload.", distance=0.3),
    KnowledgeHit(chunk_id="T1027.010#2", title="Command Obfuscation", kind="attack_technique",
                 source="https://attack.mitre.org/techniques/T1027/010/", text="Decode without executing.", distance=0.4),
]


class FakeKnowledgeBase:
    def __init__(self, hits=HITS, fail=False):
        self.hits, self.fail, self.queries = hits, fail, []

    def search(self, query, k=3, max_per_document=None):
        self.queries.append((query, k, max_per_document))
        if self.fail:
            raise ModelError("embedding server unavailable or invalid answer: timed out")
        return self.hits[:k]


class FakeModel:
    def __init__(self, evidence_ids=("ev-001",), knowledge_ids=()):
        self.evidence_ids, self.knowledge_ids, self.contexts = list(evidence_ids), list(knowledge_ids), []

    def propose(self, context_text, allowed_actions):
        self.contexts.append(context_text)
        hypothesis = Hypothesis(label="malicious", statement="s",
                                evidence_ids=self.evidence_ids, knowledge_ids=self.knowledge_ids)
        return ModelAnswer(ModelProposal(hypotheses=[hypothesis], proposed_actions=[], rationale="r"), 50, 10.0)


def run(model, knowledge):
    return build_graph(OfflineExecutor(), model=model, knowledge=knowledge).invoke({"alert": ALERT})


def test_passages_reach_the_model_in_their_own_block_with_sources():
    model = FakeModel()
    run(model, FakeKnowledgeBase())
    context = model.contexts[0]
    assert "knowledge[2]{id,title,source,text}:" in context
    assert "K1,Runbook,docs/runbook" in context
    assert context.index("evidence[") < context.index("knowledge[")


def test_query_is_built_from_engine_facts_not_raw_logs():
    kb = FakeKnowledgeBase()
    run(FakeModel(), kb)
    query, k, per_document = kb.queries[0]
    assert "powershell_encoded_command" in query
    assert "parent_process_event" in query
    assert "VwByAGkAdABl" not in query          # the raw Base64 never drives retrieval
    assert k == 3
    assert per_document == 1


def test_valid_knowledge_reference_is_kept_and_reported():
    final = run(FakeModel(knowledge_ids=["K1"]), FakeKnowledgeBase())
    assert final["hypotheses"][0]["knowledge_ids"] == ["K1"]
    assert final["verdict"]["knowledge_used"][0] == {"id": "K1", "chunk_id": "RB-PS-001#2", "source": "docs/runbook"}


def test_knowledge_cited_as_evidence_is_rejected():
    final = run(FakeModel(evidence_ids=["K1"]), FakeKnowledgeBase())
    assert "knowledge cited as evidence: K1" in final["rejected_model_output"]
    assert final["hypotheses"] == []           # documentation alone cannot support a hypothesis


def test_invented_knowledge_id_is_rejected():
    final = run(FakeModel(knowledge_ids=["K9"]), FakeKnowledgeBase())
    assert "unknown knowledge id: K9" in final["rejected_model_output"]
    assert final["hypotheses"][0]["knowledge_ids"] == []


def test_knowledge_base_failure_keeps_the_model_working():
    model = FakeModel()
    final = run(model, FakeKnowledgeBase(fail=True))
    assert final["model_status"] == "ok"
    assert "knowledge[" not in model.contexts[0]
    assert any(line.startswith("knowledge: unavailable") for line in final["log"])


def test_without_knowledge_base_the_context_is_unchanged():
    model = FakeModel()
    run(model, None)
    assert "knowledge[" not in model.contexts[0]


def test_knowledge_query_lists_gaps():
    state = {"alert": ALERT, "data_gaps": ["parent_process_event"],
             "triage": {"evidence": [{"signals": ["powershell_encoded_command"], "decode_status": "decoded"}]}}
    assert knowledge_query(state) == (
        "alert WIN-PS-001; signals powershell_encoded_command; decode decoded; missing evidence parent_process_event"
    )
