"""Integração opcional com harness2.core.schedule.run_task."""

from harness2.core.library import Library, has_experience

from .propostas import auditar_arvore, auditar_texto


class AdaptadorAuditado:
    def __init__(self, adaptador):
        self.adaptador = adaptador

    def __getattr__(self, nome):
        return getattr(self.adaptador, nome)

    def validate_tree(self, harness):
        auditar_arvore(harness)
        self.adaptador.validate_tree(harness)


class BibliotecaAuditada(Library):
    def add(self, task_id, harness, *, why="", label="", run_id="", experience=None):
        if not has_experience(experience):
            return None
        auditar_arvore(harness)
        for texto in (self.domain, task_id, why, label, run_id):
            auditar_texto("EXPERIENCE.md", texto)
        for campo in ("cue", "lesson", "evidence", "edits", "confidence"):
            auditar_texto("EXPERIENCE.md", str(experience.get(campo, "")))
        return super().add(task_id, harness, why=why, label=label, run_id=run_id,
                           experience=experience)
