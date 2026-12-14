//! The single `Store` implementation for SQLite.

use std::path::Path;

use chrono::{DateTime, Utc};
use rusqlite::types::Value;
use rusqlite::{params, params_from_iter, Connection, Row};
use trics_core::errors::{TricsError, TricsResult};
use trics_core::models::{
    now, AnalysisRun, ComposeService, ContainerSnapshot, DependencyPackage, Engine, FileAnalysis,
    FileRecord, Finding, FindingStatus, FindingSuppression, GraphEdge, ImageRecord, Language,
    MetricSample, Project, ScanRun, Severity, Symbol,
};
use trics_core::store::{FindingFilter, Store};

use crate::StoreResult;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Trics(#[from] TricsError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<StoreError> for TricsError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Trics(error) => error,
            StoreError::Sqlite(error) => TricsError::Storage(error.to_string()),
            StoreError::Json(error) => TricsError::Serialization(error.to_string()),
            StoreError::Io(error) => TricsError::Io(error),
        }
    }
}

fn time(value: &DateTime<Utc>) -> String {
    value.to_rfc3339()
}

fn parse_time(value: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(value)
        .map(|value| value.with_timezone(&Utc))
        .unwrap_or_else(|_| now())
}

fn optional_time(value: Option<&DateTime<Utc>>) -> Option<String> {
    value.map(time)
}

fn json<T: serde::Serialize>(value: &T) -> StoreResult<String> {
    Ok(serde_json::to_string(value)?)
}

fn project_from_row(row: &Row<'_>) -> rusqlite::Result<Project> {
    Ok(Project {
        id: row.get("id")?,
        name: row.get("name")?,
        root: row.get("root")?,
        description: row.get("description")?,
        created_at: parse_time(&row.get::<_, String>("created_at")?),
        updated_at: parse_time(&row.get::<_, String>("updated_at")?),
        last_indexed_at: row
            .get::<_, Option<String>>("last_indexed_at")?
            .map(|value| parse_time(&value)),
        last_analysis_at: row
            .get::<_, Option<String>>("last_analysis_at")?
            .map(|value| parse_time(&value)),
    })
}

const PROJECT_COLUMNS: &str = "id, name, root, description, created_at, updated_at, \
     last_indexed_at, last_analysis_at";

fn file_from_row(row: &Row<'_>) -> rusqlite::Result<FileRecord> {
    let language: String = row.get("language")?;
    Ok(FileRecord {
        project_id: row.get("project_id")?,
        path: row.get("path")?,
        language: language.parse().unwrap_or(Language::Other),
        hash: row.get("hash")?,
        size: row.get::<_, i64>("size")? as u64,
        lines: row.get::<_, i64>("lines")? as u64,
        modified_at: parse_time(&row.get::<_, String>("modified_at")?),
        indexed_at: parse_time(&row.get::<_, String>("indexed_at")?),
        parse_errors: row.get("parse_errors")?,
    })
}

fn symbol_from_row(row: &Row<'_>) -> rusqlite::Result<Symbol> {
    let kind: String = row.get("kind")?;
    let visibility: String = row.get("visibility")?;
    Ok(Symbol {
        id: row.get("id")?,
        project_id: row.get("project_id")?,
        file_path: row.get("file_path")?,
        name: row.get("name")?,
        kind: kind
            .parse()
            .unwrap_or(trics_core::models::SymbolKind::Other),
        visibility: match visibility.as_str() {
            "public" => trics_core::models::Visibility::Public,
            "protected" => trics_core::models::Visibility::Protected,
            "private" => trics_core::models::Visibility::Private,
            _ => trics_core::models::Visibility::Unknown,
        },
        signature: row.get("signature")?,
        start_line: row.get::<_, i64>("start_line")? as u32,
        start_column: row.get::<_, i64>("start_column")? as u32,
        end_line: row.get::<_, i64>("end_line")? as u32,
        parent: row.get("parent")?,
        is_test: row.get::<_, i64>("is_test")? != 0,
        exported: row.get::<_, i64>("exported")? != 0,
    })
}

fn edge_from_row(row: &Row<'_>) -> rusqlite::Result<GraphEdge> {
    let kind: String = row.get("kind")?;
    let confidence: String = row.get("confidence")?;
    Ok(GraphEdge {
        project_id: row.get("project_id")?,
        from_path: row.get("from_path")?,
        to_path: row.get("to_path")?,
        kind: kind
            .parse()
            .unwrap_or(trics_core::models::EdgeKind::Reference),
        confidence: match confidence.as_str() {
            "resolved" => trics_core::models::RelationConfidence::Resolved,
            "probable" => trics_core::models::RelationConfidence::Probable,
            _ => trics_core::models::RelationConfidence::Unresolved,
        },
        symbol: row.get("symbol")?,
        evidence: row.get("evidence")?,
    })
}

fn finding_from_row(row: &Row<'_>) -> rusqlite::Result<Finding> {
    let engine: String = row.get("engine")?;
    let severity: String = row.get("severity")?;
    let confidence: String = row.get("confidence")?;
    let status: String = row.get("status")?;
    let refs: String = row.get("refs")?;
    Ok(Finding {
        id: row.get("id")?,
        project_id: row.get("project_id")?,
        engine: engine.parse().unwrap_or(Engine::Engine),
        rule_id: row.get("rule_id")?,
        title: row.get("title")?,
        description: row.get("description")?,
        severity: severity.parse().unwrap_or(Severity::Medium),
        confidence: confidence
            .parse()
            .unwrap_or(trics_core::models::Confidence::Medium),
        file_path: row.get("file_path")?,
        line: row.get::<_, Option<i64>>("line")?.map(|value| value as u32),
        column: row
            .get::<_, Option<i64>>("column_no")?
            .map(|value| value as u32),
        end_line: row
            .get::<_, Option<i64>>("end_line")?
            .map(|value| value as u32),
        evidence: row.get("evidence")?,
        remediation: row.get("remediation")?,
        references: serde_json::from_str(&refs).unwrap_or_default(),
        detected_at: parse_time(&row.get::<_, String>("detected_at")?),
        status: status.parse().unwrap_or(FindingStatus::Open),
        suppression_reason: row.get("suppression_reason")?,
        fingerprint: row.get("fingerprint")?,
        scope: row.get("scope")?,
    })
}

fn scan_from_row(row: &Row<'_>) -> rusqlite::Result<ScanRun> {
    let engine: String = row.get("engine")?;
    let metadata: String = row.get("metadata")?;
    Ok(ScanRun {
        id: row.get("id")?,
        project_id: row.get("project_id")?,
        engine: engine.parse().unwrap_or(Engine::Engine),
        started_at: parse_time(&row.get::<_, String>("started_at")?),
        finished_at: row
            .get::<_, Option<String>>("finished_at")?
            .map(|value| parse_time(&value)),
        status: row.get("status")?,
        finding_count: row.get::<_, i64>("finding_count")? as usize,
        metadata: serde_json::from_str(&metadata).unwrap_or(serde_json::json!({})),
    })
}

fn analysis_from_row(row: &Row<'_>) -> rusqlite::Result<AnalysisRun> {
    let summary: String = row.get("summary")?;
    Ok(AnalysisRun {
        id: row.get("id")?,
        project_id: row.get("project_id")?,
        mode: row.get("mode")?,
        started_at: parse_time(&row.get::<_, String>("started_at")?),
        finished_at: row
            .get::<_, Option<String>>("finished_at")?
            .map(|value| parse_time(&value)),
        status: row.get("status")?,
        summary: serde_json::from_str(&summary).unwrap_or(serde_json::json!({})),
    })
}

impl Store for crate::SqliteStore {
    fn path(&self) -> String {
        self.path.display().to_string()
    }

    // ---- projects -------------------------------------------------------

    fn insert_project(&self, project: &Project) -> TricsResult<()> {
        let guard = self.lock()?;
        guard.execute(
            "INSERT INTO projects (id,name,root,description,created_at,updated_at,last_indexed_at,last_analysis_at) \
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                project.id,
                project.name,
                project.root,
                project.description,
                time(&project.created_at),
                time(&project.updated_at),
                optional_time(project.last_indexed_at.as_ref()),
                optional_time(project.last_analysis_at.as_ref()),
            ],
        )?;
        Ok(())
    }

    fn update_project(&self, project: &Project) -> TricsResult<()> {
        let guard = self.lock()?;
        let changed = guard.execute(
            "UPDATE projects SET name=?2, root=?3, description=?4, updated_at=?5, \
             last_indexed_at=?6, last_analysis_at=?7 WHERE id=?1",
            params![
                project.id,
                project.name,
                project.root,
                project.description,
                time(&project.updated_at),
                optional_time(project.last_indexed_at.as_ref()),
                optional_time(project.last_analysis_at.as_ref()),
            ],
        )?;
        if changed == 0 {
            return Err(TricsError::not_found("project", &project.id));
        }
        Ok(())
    }

    fn find_project_by_root(&self, root: &str) -> TricsResult<Option<Project>> {
        let guard = self.lock()?;
        let mut statement = guard.prepare(&format!(
            "SELECT {PROJECT_COLUMNS} FROM projects WHERE root = ?1"
        ))?;
        let mut rows = statement.query_map(params![root], project_from_row)?;
        match rows.next() {
            Some(row) => Ok(Some(row?)),
            None => Ok(None),
        }
    }

    fn get_project(&self, id: &str) -> TricsResult<Option<Project>> {
        let guard = self.lock()?;
        let mut statement = guard.prepare(&format!(
            "SELECT {PROJECT_COLUMNS} FROM projects WHERE id = ?1"
        ))?;
        let mut rows = statement.query_map(params![id], project_from_row)?;
        match rows.next() {
            Some(row) => Ok(Some(row?)),
            None => Ok(None),
        }
    }

    fn list_projects(&self) -> TricsResult<Vec<Project>> {
        let guard = self.lock()?;
        let mut statement = guard.prepare(&format!(
            "SELECT {PROJECT_COLUMNS} FROM projects ORDER BY updated_at DESC"
        ))?;
        let rows = statement.query_map([], project_from_row)?;
        let mut projects = Vec::new();
        for row in rows {
            projects.push(row?);
        }
        Ok(projects)
    }

    fn delete_project(&self, id: &str) -> TricsResult<()> {
        let guard = self.lock()?;
        guard.execute("DELETE FROM projects WHERE id = ?1", params![id])?;
        Ok(())
    }

    // ---- files ----------------------------------------------------------

    fn upsert_file(&self, file: &FileRecord) -> TricsResult<()> {
        let guard = self.lock()?;
        guard.execute(
            "INSERT INTO files (project_id,path,language,hash,size,lines,modified_at,indexed_at,parse_errors) \
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9) \
             ON CONFLICT(project_id,path) DO UPDATE SET language=excluded.language, hash=excluded.hash, \
             size=excluded.size, lines=excluded.lines, modified_at=excluded.modified_at, \
             indexed_at=excluded.indexed_at, parse_errors=excluded.parse_errors",
            params![
                file.project_id,
                file.path,
                file.language.as_str(),
                file.hash,
                file.size as i64,
                file.lines as i64,
                time(&file.modified_at),
                time(&file.indexed_at),
                file.parse_errors,
            ],
        )?;
        Ok(())
    }

    fn delete_file(&self, project_id: &str, path: &str) -> TricsResult<()> {
        let guard = self.lock()?;
        guard.execute(
            "DELETE FROM files WHERE project_id = ?1 AND path = ?2",
            params![project_id, path],
        )?;
        Ok(())
    }

    fn list_files(&self, project_id: &str) -> TricsResult<Vec<FileRecord>> {
        let guard = self.lock()?;
        let mut statement = guard.prepare(
            "SELECT project_id,path,language,hash,size,lines,modified_at,indexed_at,parse_errors \
             FROM files WHERE project_id = ?1 ORDER BY path",
        )?;
        let rows = statement.query_map(params![project_id], file_from_row)?;
        let mut files = Vec::new();
        for row in rows {
            files.push(row?);
        }
        Ok(files)
    }

    fn replace_file_analysis(&self, analysis: &FileAnalysis) -> TricsResult<()> {
        let guard = self.lock()?;
        guard.execute(
            "INSERT INTO file_analyses (project_id,path,language,data) VALUES (?1,?2,?3,?4) \
             ON CONFLICT(project_id,path) DO UPDATE SET language=excluded.language, data=excluded.data",
            params![
                analysis.project_id,
                analysis.path,
                analysis.language.as_str(),
                json(analysis)?,
            ],
        )?;
        Ok(())
    }

    fn delete_file_analysis(&self, project_id: &str, path: &str) -> TricsResult<()> {
        let guard = self.lock()?;
        guard.execute(
            "DELETE FROM file_analyses WHERE project_id = ?1 AND path = ?2",
            params![project_id, path],
        )?;
        Ok(())
    }

    fn list_file_analyses(&self, project_id: &str) -> TricsResult<Vec<FileAnalysis>> {
        let guard = self.lock()?;
        let mut statement =
            guard.prepare("SELECT data FROM file_analyses WHERE project_id = ?1")?;
        let rows = statement.query_map(params![project_id], |row| row.get::<_, String>(0))?;
        let mut analyses = Vec::new();
        for row in rows {
            let data: String = row?;
            if let Ok(analysis) = serde_json::from_str::<FileAnalysis>(&data) {
                analyses.push(analysis);
            }
        }
        Ok(analyses)
    }

    fn replace_file_symbols(
        &self,
        project_id: &str,
        path: &str,
        symbols: &[Symbol],
    ) -> TricsResult<()> {
        let mut guard = self.lock()?;
        let transaction = guard.transaction()?;
        transaction.execute(
            "DELETE FROM symbols WHERE project_id = ?1 AND file_path = ?2",
            params![project_id, path],
        )?;
        for symbol in symbols {
            transaction.execute(
                "INSERT INTO symbols (id,project_id,file_path,name,kind,visibility,signature, \
                 start_line,start_column,end_line,parent,is_test,exported) \
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
                params![
                    symbol.id,
                    symbol.project_id,
                    symbol.file_path,
                    symbol.name,
                    symbol.kind.as_str(),
                    symbol.visibility.as_str(),
                    symbol.signature,
                    symbol.start_line as i64,
                    symbol.start_column as i64,
                    symbol.end_line as i64,
                    symbol.parent,
                    symbol.is_test as i64,
                    symbol.exported as i64,
                ],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    fn list_symbols(&self, project_id: &str) -> TricsResult<Vec<Symbol>> {
        let guard = self.lock()?;
        let mut statement = guard.prepare(
            "SELECT id,project_id,file_path,name,kind,visibility,signature,start_line,start_column, \
             end_line,parent,is_test,exported FROM symbols WHERE project_id = ?1",
        )?;
        let rows = statement.query_map(params![project_id], symbol_from_row)?;
        let mut symbols = Vec::new();
        for row in rows {
            symbols.push(row?);
        }
        Ok(symbols)
    }

    fn search_symbols(
        &self,
        project_id: &str,
        tokens: &[String],
        limit: usize,
    ) -> TricsResult<Vec<Symbol>> {
        if tokens.is_empty() {
            return Ok(Vec::new());
        }
        let guard = self.lock()?;
        let mut sql = String::from(
            "SELECT id,project_id,file_path,name,kind,visibility,signature,start_line, \
             start_column,end_line,parent,is_test,exported FROM symbols WHERE project_id = ?1 AND (",
        );
        let mut values: Vec<Value> = vec![Value::Text(project_id.to_string())];
        for (index, token) in tokens.iter().enumerate() {
            if index > 0 {
                sql.push_str(" OR ");
            }
            let position = values.len() + 1;
            let pattern = format!("%{}%", token.to_ascii_lowercase());
            sql.push_str(&format!(
                "lower(name) LIKE ?{position} OR lower(file_path) LIKE ?{position} OR lower(signature) LIKE ?{position}"
            ));
            values.push(Value::Text(pattern));
        }
        sql.push_str(") ORDER BY name LIMIT ?");
        values.push(Value::Integer(limit.min(i64::MAX as usize) as i64));
        let mut statement = guard.prepare(&sql)?;
        let rows = statement.query_map(params_from_iter(values), symbol_from_row)?;
        let mut symbols = Vec::new();
        for row in rows {
            symbols.push(row?);
        }
        Ok(symbols)
    }

    fn search_files(
        &self,
        project_id: &str,
        tokens: &[String],
        limit: usize,
    ) -> TricsResult<Vec<FileRecord>> {
        if tokens.is_empty() {
            return Ok(Vec::new());
        }
        let guard = self.lock()?;
        let mut sql = String::from(
            "SELECT project_id,path,language,hash,size,lines,modified_at,indexed_at,parse_errors \
             FROM files WHERE project_id = ?1 AND (",
        );
        let mut values: Vec<Value> = vec![Value::Text(project_id.to_string())];
        for (index, token) in tokens.iter().enumerate() {
            if index > 0 {
                sql.push_str(" OR ");
            }
            let position = values.len() + 1;
            sql.push_str(&format!("lower(path) LIKE ?{position}"));
            values.push(Value::Text(format!("%{}%", token.to_ascii_lowercase())));
        }
        sql.push_str(") ORDER BY path LIMIT ?");
        values.push(Value::Integer(limit.min(i64::MAX as usize) as i64));
        let mut statement = guard.prepare(&sql)?;
        let rows = statement.query_map(params_from_iter(values), file_from_row)?;
        let mut files = Vec::new();
        for row in rows {
            files.push(row?);
        }
        Ok(files)
    }

    fn replace_edges(&self, project_id: &str, edges: &[GraphEdge]) -> TricsResult<()> {
        let mut guard = self.lock()?;
        let transaction = guard.transaction()?;
        transaction.execute(
            "DELETE FROM graph_edges WHERE project_id = ?1",
            params![project_id],
        )?;
        for edge in edges {
            transaction.execute(
                "INSERT INTO graph_edges (project_id,from_path,to_path,kind,confidence,symbol,evidence) \
                 VALUES (?1,?2,?3,?4,?5,?6,?7)",
                params![
                    edge.project_id,
                    edge.from_path,
                    edge.to_path,
                    edge.kind.as_str(),
                    edge.confidence.as_str(),
                    edge.symbol,
                    edge.evidence,
                ],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    fn list_edges(&self, project_id: &str) -> TricsResult<Vec<GraphEdge>> {
        let guard = self.lock()?;
        let mut statement = guard.prepare(
            "SELECT project_id,from_path,to_path,kind,confidence,symbol,evidence \
             FROM graph_edges WHERE project_id = ?1",
        )?;
        let rows = statement.query_map(params![project_id], edge_from_row)?;
        let mut edges = Vec::new();
        for row in rows {
            edges.push(row?);
        }
        Ok(edges)
    }

    // ---- findings -------------------------------------------------------

    fn upsert_findings(&self, findings: &[Finding]) -> TricsResult<usize> {
        let mut guard = self.lock()?;
        let transaction = guard.transaction()?;
        let mut count = 0;
        {
            let mut statement = transaction.prepare(
                "INSERT INTO findings (id,project_id,engine,rule_id,title,description,severity, \
                 confidence,file_path,line,column_no,end_line,evidence,remediation,refs,detected_at, \
                 status,suppression_reason,fingerprint,scope) \
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20) \
                 ON CONFLICT(project_id,fingerprint) DO UPDATE SET severity=excluded.severity, \
                 confidence=excluded.confidence, title=excluded.title, description=excluded.description, \
                 file_path=excluded.file_path, line=excluded.line, column_no=excluded.column_no, \
                 end_line=excluded.end_line, evidence=excluded.evidence, remediation=excluded.remediation, \
                 refs=excluded.refs, detected_at=excluded.detected_at, scope=excluded.scope, \
                 status=CASE WHEN findings.status = 'suppressed' THEN 'suppressed' ELSE 'open' END",
            )?;
            for finding in findings {
                let refs = json(&finding.references)?;
                let fingerprint = finding.fingerprint.clone();
                statement.execute(params![
                    finding.id,
                    finding.project_id,
                    finding.engine.as_str(),
                    finding.rule_id,
                    finding.title,
                    finding.description,
                    finding.severity.as_str(),
                    finding.confidence.as_str(),
                    finding.file_path,
                    finding.line.map(|value| value as i64),
                    finding.column.map(|value| value as i64),
                    finding.end_line.map(|value| value as i64),
                    finding.evidence,
                    finding.remediation,
                    refs,
                    time(&finding.detected_at),
                    finding.status.as_str(),
                    finding.suppression_reason,
                    fingerprint,
                    finding.scope,
                ])?;
                count += 1;
            }
        }
        transaction.commit()?;
        Ok(count)
    }

    fn list_findings(&self, project_id: &str, filter: &FindingFilter) -> TricsResult<Vec<Finding>> {
        let guard = self.lock()?;
        let mut sql = String::from(
            "SELECT id,project_id,engine,rule_id,title,description,severity,confidence,file_path, \
             line,column_no,end_line,evidence,remediation,refs,detected_at,status, \
             suppression_reason,fingerprint,scope FROM findings WHERE project_id = ?",
        );
        let mut values: Vec<Value> = vec![Value::Text(project_id.to_string())];
        if let Some(engine) = filter.engine {
            sql.push_str(" AND engine = ?");
            values.push(Value::Text(engine.as_str().to_string()));
        }
        if let Some(severity) = filter.severity {
            sql.push_str(" AND severity = ?");
            values.push(Value::Text(severity.as_str().to_string()));
        }
        if let Some(status) = filter.status {
            sql.push_str(" AND status = ?");
            values.push(Value::Text(status.as_str().to_string()));
        }
        if let Some(file) = &filter.file {
            sql.push_str(" AND file_path = ?");
            values.push(Value::Text(file.clone()));
        }
        if let Some(rule) = &filter.rule {
            sql.push_str(" AND rule_id = ?");
            values.push(Value::Text(rule.clone()));
        }
        sql.push_str(
            " ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 \
             WHEN 'low' THEN 3 ELSE 4 END, file_path, line",
        );
        if let Some(limit) = filter.limit {
            sql.push_str(&format!(" LIMIT {}", limit.max(1)));
        }
        let mut statement = guard.prepare(&sql)?;
        let rows = statement.query_map(params_from_iter(values), finding_from_row)?;
        let mut findings = Vec::new();
        for row in rows {
            findings.push(row?);
        }
        Ok(findings)
    }

    fn get_finding(&self, id: &str) -> TricsResult<Option<Finding>> {
        let guard = self.lock()?;
        let mut statement = guard.prepare(
            "SELECT id,project_id,engine,rule_id,title,description,severity,confidence,file_path, \
             line,column_no,end_line,evidence,remediation,refs,detected_at,status, \
             suppression_reason,fingerprint,scope FROM findings WHERE id = ?1",
        )?;
        let mut rows = statement.query_map(params![id], finding_from_row)?;
        match rows.next() {
            Some(row) => Ok(Some(row?)),
            None => Ok(None),
        }
    }

    fn update_finding_status(&self, id: &str, status: FindingStatus) -> TricsResult<()> {
        let guard = self.lock()?;
        let changed = guard.execute(
            "UPDATE findings SET status = ?2 WHERE id = ?1",
            params![id, status.as_str()],
        )?;
        if changed == 0 {
            return Err(TricsError::not_found("finding", id));
        }
        Ok(())
    }

    fn reconcile_findings(
        &self,
        project_id: &str,
        engine: Engine,
        seen_fingerprints: &[String],
    ) -> TricsResult<usize> {
        let guard = self.lock()?;
        let changed = if seen_fingerprints.is_empty() {
            guard.execute(
                "UPDATE findings SET status = 'resolved' WHERE project_id = ?1 AND engine = ?2 \
                 AND status = 'open'",
                params![project_id, engine.as_str()],
            )?
        } else {
            let placeholders = vec!["?"; seen_fingerprints.len()].join(",");
            let sql = format!(
                "UPDATE findings SET status = 'resolved' WHERE project_id = ?1 AND engine = ?2 \
                 AND status = 'open' AND fingerprint NOT IN ({placeholders})"
            );
            let mut values: Vec<Value> = vec![
                Value::Text(project_id.to_string()),
                Value::Text(engine.as_str().to_string()),
            ];
            values.extend(
                seen_fingerprints
                    .iter()
                    .map(|value| Value::Text(value.clone())),
            );
            guard.execute(&sql, params_from_iter(values))?
        };
        Ok(changed)
    }

    fn add_suppression(&self, suppression: &FindingSuppression) -> TricsResult<()> {
        let mut guard = self.lock()?;
        let transaction = guard.transaction()?;
        transaction.execute(
            "INSERT INTO finding_suppressions (project_id,fingerprint,rule_id,reason,created_at) \
             VALUES (?1,?2,?3,?4,?5) ON CONFLICT(project_id,fingerprint) DO UPDATE SET \
             reason=excluded.reason, created_at=excluded.created_at",
            params![
                suppression.project_id,
                suppression.fingerprint,
                suppression.rule_id,
                suppression.reason,
                time(&suppression.created_at),
            ],
        )?;
        transaction.execute(
            "UPDATE findings SET status = 'suppressed', suppression_reason = ?3 \
             WHERE project_id = ?1 AND fingerprint = ?2",
            params![
                suppression.project_id,
                suppression.fingerprint,
                suppression.reason
            ],
        )?;
        transaction.commit()?;
        Ok(())
    }

    fn list_suppressions(&self, project_id: &str) -> TricsResult<Vec<FindingSuppression>> {
        let guard = self.lock()?;
        let mut statement = guard.prepare(
            "SELECT project_id,fingerprint,rule_id,reason,created_at FROM finding_suppressions \
             WHERE project_id = ?1 ORDER BY created_at DESC",
        )?;
        let rows = statement.query_map(params![project_id], |row| {
            Ok(FindingSuppression {
                project_id: row.get(0)?,
                fingerprint: row.get(1)?,
                rule_id: row.get(2)?,
                reason: row.get(3)?,
                created_at: parse_time(&row.get::<_, String>(4)?),
            })
        })?;
        let mut suppressions = Vec::new();
        for row in rows {
            suppressions.push(row?);
        }
        Ok(suppressions)
    }

    fn remove_suppression(&self, project_id: &str, fingerprint: &str) -> TricsResult<()> {
        let mut guard = self.lock()?;
        let transaction = guard.transaction()?;
        transaction.execute(
            "DELETE FROM finding_suppressions WHERE project_id = ?1 AND fingerprint = ?2",
            params![project_id, fingerprint],
        )?;
        transaction.execute(
            "UPDATE findings SET status = 'open', suppression_reason = NULL \
             WHERE project_id = ?1 AND fingerprint = ?2 AND status = 'suppressed'",
            params![project_id, fingerprint],
        )?;
        transaction.commit()?;
        Ok(())
    }

    // ---- dependency inventory ------------------------------------------

    fn replace_packages(
        &self,
        project_id: &str,
        packages: &[DependencyPackage],
    ) -> TricsResult<()> {
        let mut guard = self.lock()?;
        let transaction = guard.transaction()?;
        transaction.execute(
            "DELETE FROM dependency_packages WHERE project_id = ?1",
            params![project_id],
        )?;
        for package in packages {
            transaction.execute(
                "INSERT OR IGNORE INTO dependency_packages \
                 (project_id,ecosystem,name,version,direct,source_file) VALUES (?1,?2,?3,?4,?5,?6)",
                params![
                    project_id,
                    package.ecosystem,
                    package.name,
                    package.version,
                    package.direct as i64,
                    package.source_file,
                ],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    fn list_packages(&self, project_id: &str) -> TricsResult<Vec<DependencyPackage>> {
        let guard = self.lock()?;
        let mut statement = guard.prepare(
            "SELECT project_id,ecosystem,name,version,direct,source_file FROM dependency_packages \
             WHERE project_id = ?1 ORDER BY ecosystem, name",
        )?;
        let rows = statement.query_map(params![project_id], |row| {
            Ok(DependencyPackage {
                project_id: row.get(0)?,
                ecosystem: row.get(1)?,
                name: row.get(2)?,
                version: row.get(3)?,
                direct: row.get::<_, i64>(4)? != 0,
                source_file: row.get(5)?,
            })
        })?;
        let mut packages = Vec::new();
        for row in rows {
            packages.push(row?);
        }
        Ok(packages)
    }

    // ---- scans and analyses --------------------------------------------

    fn insert_scan(&self, scan: &ScanRun) -> TricsResult<()> {
        let guard = self.lock()?;
        guard.execute(
            "INSERT INTO scan_runs (id,project_id,engine,started_at,finished_at,status,finding_count,metadata) \
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8) \
             ON CONFLICT(id) DO UPDATE SET finished_at=excluded.finished_at, status=excluded.status, \
             finding_count=excluded.finding_count, metadata=excluded.metadata",
            params![
                scan.id,
                scan.project_id,
                scan.engine.as_str(),
                time(&scan.started_at),
                optional_time(scan.finished_at.as_ref()),
                scan.status,
                scan.finding_count as i64,
                json(&scan.metadata)?,
            ],
        )?;
        Ok(())
    }

    fn update_scan(&self, scan: &ScanRun) -> TricsResult<()> {
        self.insert_scan(scan)
    }

    fn list_scans(&self, project_id: &str, limit: usize) -> TricsResult<Vec<ScanRun>> {
        let guard = self.lock()?;
        let mut statement = guard.prepare(
            "SELECT id,project_id,engine,started_at,finished_at,status,finding_count,metadata \
             FROM scan_runs WHERE project_id = ?1 ORDER BY started_at DESC LIMIT ?2",
        )?;
        let rows = statement.query_map(params![project_id, limit as i64], scan_from_row)?;
        let mut scans = Vec::new();
        for row in rows {
            scans.push(row?);
        }
        Ok(scans)
    }

    fn insert_analysis(&self, run: &AnalysisRun) -> TricsResult<()> {
        let guard = self.lock()?;
        guard.execute(
            "INSERT INTO analysis_runs (id,project_id,mode,started_at,finished_at,status,summary) \
             VALUES (?1,?2,?3,?4,?5,?6,?7) \
             ON CONFLICT(id) DO UPDATE SET finished_at=excluded.finished_at, status=excluded.status, \
             summary=excluded.summary",
            params![
                run.id,
                run.project_id,
                run.mode,
                time(&run.started_at),
                optional_time(run.finished_at.as_ref()),
                run.status,
                json(&run.summary)?,
            ],
        )?;
        Ok(())
    }

    fn update_analysis(&self, run: &AnalysisRun) -> TricsResult<()> {
        self.insert_analysis(run)
    }

    fn get_analysis(&self, id: &str) -> TricsResult<Option<AnalysisRun>> {
        let guard = self.lock()?;
        let mut statement = guard.prepare(
            "SELECT id,project_id,mode,started_at,finished_at,status,summary \
             FROM analysis_runs WHERE id = ?1",
        )?;
        let mut rows = statement.query_map(params![id], analysis_from_row)?;
        match rows.next() {
            Some(row) => Ok(Some(row?)),
            None => Ok(None),
        }
    }

    fn list_analyses(&self, project_id: &str, limit: usize) -> TricsResult<Vec<AnalysisRun>> {
        let guard = self.lock()?;
        let mut statement = guard.prepare(
            "SELECT id,project_id,mode,started_at,finished_at,status,summary \
             FROM analysis_runs WHERE project_id = ?1 ORDER BY started_at DESC LIMIT ?2",
        )?;
        let rows = statement.query_map(params![project_id, limit as i64], analysis_from_row)?;
        let mut runs = Vec::new();
        for row in rows {
            runs.push(row?);
        }
        Ok(runs)
    }

    // ---- Docker observations -------------------------------------------

    fn replace_containers(
        &self,
        project_id: &str,
        containers: &[ContainerSnapshot],
    ) -> TricsResult<()> {
        let mut guard = self.lock()?;
        let transaction = guard.transaction()?;
        transaction.execute(
            "DELETE FROM containers WHERE project_id = ?1",
            params![project_id],
        )?;
        for container in containers {
            transaction.execute(
                "INSERT INTO containers (project_id,id,name,image,state,status,sampled_at,data) \
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                params![
                    project_id,
                    container.id,
                    container.name,
                    container.image,
                    container.state,
                    container.status,
                    optional_time(container.sampled_at.as_ref()),
                    json(container)?,
                ],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    fn list_containers(&self, project_id: &str) -> TricsResult<Vec<ContainerSnapshot>> {
        let guard = self.lock()?;
        let mut statement =
            guard.prepare("SELECT data FROM containers WHERE project_id = ?1 ORDER BY name")?;
        let rows = statement.query_map(params![project_id], |row| row.get::<_, String>(0))?;
        let mut containers = Vec::new();
        for row in rows {
            if let Ok(value) = serde_json::from_str::<ContainerSnapshot>(&row?) {
                containers.push(value);
            }
        }
        Ok(containers)
    }

    fn replace_images(&self, project_id: &str, images: &[ImageRecord]) -> TricsResult<()> {
        let mut guard = self.lock()?;
        let transaction = guard.transaction()?;
        transaction.execute(
            "DELETE FROM images WHERE project_id = ?1",
            params![project_id],
        )?;
        for image in images {
            transaction.execute(
                "INSERT INTO images (project_id,id,data) VALUES (?1,?2,?3)",
                params![project_id, image.id, json(image)?],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    fn list_images(&self, project_id: &str) -> TricsResult<Vec<ImageRecord>> {
        let guard = self.lock()?;
        let mut statement = guard.prepare("SELECT data FROM images WHERE project_id = ?1")?;
        let rows = statement.query_map(params![project_id], |row| row.get::<_, String>(0))?;
        let mut images = Vec::new();
        for row in rows {
            if let Ok(value) = serde_json::from_str::<ImageRecord>(&row?) {
                images.push(value);
            }
        }
        Ok(images)
    }

    fn replace_compose_services(
        &self,
        project_id: &str,
        services: &[ComposeService],
    ) -> TricsResult<()> {
        let mut guard = self.lock()?;
        let transaction = guard.transaction()?;
        transaction.execute(
            "DELETE FROM compose_services WHERE project_id = ?1",
            params![project_id],
        )?;
        for service in services {
            transaction.execute(
                "INSERT INTO compose_services (project_id,name,data) VALUES (?1,?2,?3)",
                params![project_id, service.name, json(service)?],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    fn list_compose_services(&self, project_id: &str) -> TricsResult<Vec<ComposeService>> {
        let guard = self.lock()?;
        let mut statement = guard
            .prepare("SELECT data FROM compose_services WHERE project_id = ?1 ORDER BY name")?;
        let rows = statement.query_map(params![project_id], |row| row.get::<_, String>(0))?;
        let mut services = Vec::new();
        for row in rows {
            if let Ok(value) = serde_json::from_str::<ComposeService>(&row?) {
                services.push(value);
            }
        }
        Ok(services)
    }

    fn insert_metric_samples(&self, samples: &[MetricSample]) -> TricsResult<()> {
        if samples.is_empty() {
            return Ok(());
        }
        let mut guard = self.lock()?;
        let transaction = guard.transaction()?;
        {
            let mut statement = transaction.prepare(
                "INSERT INTO metric_samples (project_id,container_id,sampled_at,cpu_percent, \
                 memory_used,memory_limit,network_rx,network_tx) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            )?;
            for sample in samples {
                statement.execute(params![
                    sample.project_id,
                    sample.container_id,
                    time(&sample.sampled_at),
                    sample.cpu_percent,
                    sample.memory_used as i64,
                    sample.memory_limit as i64,
                    sample.network_rx as i64,
                    sample.network_tx as i64,
                ])?;
            }
        }
        transaction.commit()?;
        Ok(())
    }

    fn list_metric_samples(
        &self,
        project_id: &str,
        container_id: &str,
        limit: usize,
    ) -> TricsResult<Vec<MetricSample>> {
        let guard = self.lock()?;
        let mut statement = guard.prepare(
            "SELECT project_id,container_id,sampled_at,cpu_percent,memory_used,memory_limit, \
             network_rx,network_tx FROM metric_samples WHERE project_id = ?1 AND container_id = ?2 \
             ORDER BY sampled_at DESC LIMIT ?3",
        )?;
        let rows = statement.query_map(params![project_id, container_id, limit as i64], |row| {
            Ok(MetricSample {
                project_id: row.get(0)?,
                container_id: row.get(1)?,
                sampled_at: parse_time(&row.get::<_, String>(2)?),
                cpu_percent: row.get(3)?,
                memory_used: row.get::<_, i64>(4)? as u64,
                memory_limit: row.get::<_, i64>(5)? as u64,
                network_rx: row.get::<_, i64>(6)? as u64,
                network_tx: row.get::<_, i64>(7)? as u64,
            })
        })?;
        let mut samples = Vec::new();
        for row in rows {
            samples.push(row?);
        }
        Ok(samples)
    }

    fn prune_metric_samples(
        &self,
        project_id: &str,
        keep_per_container: u32,
    ) -> TricsResult<usize> {
        let guard = self.lock()?;
        let changed = guard.execute(
            "DELETE FROM metric_samples WHERE project_id = ?1 AND id NOT IN (\
                SELECT id FROM (\
                    SELECT id, ROW_NUMBER() OVER (PARTITION BY container_id ORDER BY sampled_at DESC) AS rn \
                    FROM metric_samples WHERE project_id = ?1\
                ) WHERE rn <= ?2\
             )",
            params![project_id, keep_per_container as i64],
        )?;
        Ok(changed)
    }

    // ---- settings and maintenance --------------------------------------

    fn get_setting(&self, key: &str) -> TricsResult<Option<String>> {
        let guard = self.lock()?;
        let mut statement = guard.prepare("SELECT value FROM settings WHERE key = ?1")?;
        let mut rows = statement.query_map(params![key], |row| row.get::<_, String>(0))?;
        match rows.next() {
            Some(row) => Ok(Some(row?)),
            None => Ok(None),
        }
    }

    fn set_setting(&self, key: &str, value: &str) -> TricsResult<()> {
        let guard = self.lock()?;
        guard.execute(
            "INSERT INTO settings (key,value) VALUES (?1,?2) \
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    fn backup_to(&self, path: &Path) -> TricsResult<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        let guard = self.lock()?;
        let mut destination = Connection::open(path)?;
        let backup = rusqlite::backup::Backup::new(&guard, &mut destination)?;
        backup.run_to_completion(128, std::time::Duration::from_millis(5), None)?;
        Ok(())
    }

    fn integrity_check(&self) -> TricsResult<Vec<String>> {
        let guard = self.lock()?;
        let mut statement = guard.prepare("PRAGMA integrity_check")?;
        let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
        let mut messages = Vec::new();
        for row in rows {
            messages.push(row?);
        }
        Ok(messages)
    }

    fn optimize(&self) -> TricsResult<()> {
        let guard = self.lock()?;
        guard.execute_batch("PRAGMA optimize; ANALYZE;")?;
        Ok(())
    }

    fn last_indexed_at(&self, project_id: &str) -> TricsResult<Option<DateTime<Utc>>> {
        let guard = self.lock()?;
        let value: Option<String> = guard
            .query_row(
                "SELECT last_indexed_at FROM projects WHERE id = ?1",
                params![project_id],
                |row| row.get(0),
            )
            .ok()
            .flatten();
        Ok(value.map(|value| parse_time(&value)))
    }

    fn database_exists(&self, path: &Path) -> bool {
        path == self.path
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use trics_core::models::{now, Project};

    fn project(id: &str) -> Project {
        Project {
            id: id.into(),
            name: "p".into(),
            root: format!("/tmp/{id}"),
            description: String::new(),
            created_at: now(),
            updated_at: now(),
            last_indexed_at: None,
            last_analysis_at: None,
        }
    }

    #[test]
    fn packages_bind_to_the_authoritative_project_not_the_parser_default() {
        let store = crate::SqliteStore::open_in_memory().unwrap();
        store.insert_project(&project("p1")).unwrap();
        let package = trics_core::models::DependencyPackage {
            project_id: String::new(),
            ecosystem: "cargo".into(),
            name: "serde".into(),
            version: "1.0.0".into(),
            direct: true,
            source_file: "Cargo.lock".into(),
        };
        store.replace_packages("p1", &[package]).unwrap();
        let stored = store.list_packages("p1").unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].project_id, "p1");
    }

    #[test]
    fn suppression_status_survives_a_rescan_upsert() {
        let store = crate::SqliteStore::open_in_memory().unwrap();
        let project = project("p2");
        store.insert_project(&project).unwrap();
        let mut finding = trics_core::models::Finding::new(
            &project.id,
            trics_core::models::Engine::Guard,
            "TEST",
            "test finding",
            trics_core::models::Severity::High,
            trics_core::models::Confidence::High,
        )
        .with_location("src/a.rs", 3)
        .with_evidence("evidence");
        finding.fingerprint();
        store.upsert_findings(&[finding.clone()]).unwrap();
        store
            .add_suppression(&trics_core::models::FindingSuppression {
                project_id: project.id.clone(),
                fingerprint: finding.fingerprint.clone(),
                rule_id: finding.rule_id.clone(),
                reason: "accepted risk".into(),
                created_at: now(),
            })
            .unwrap();
        store.upsert_findings(&[finding.clone()]).unwrap();
        let stored = store
            .list_findings(&project.id, &Default::default())
            .unwrap();
        assert_eq!(
            stored[0].status,
            trics_core::models::FindingStatus::Suppressed
        );
        assert_eq!(
            stored[0].suppression_reason.as_deref(),
            Some("accepted risk")
        );
    }
}
