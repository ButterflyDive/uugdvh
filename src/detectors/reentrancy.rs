// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
use crate::context::WorkspaceContext;
use crate::detectors::{Detector, Finding, Severity, Confidence};

pub struct ReentrancyDetector;

impl Detector for ReentrancyDetector {
    fn id(&self) -> &str { "REENTRANCY" }
    fn title(&self) -> &str { "Reentrancy" }
    fn severity(&self) -> Severity { Severity::High }
    fn confidence(&self) -> Confidence { Confidence::High }
    fn description(&self) -> &str { "State write after external call without nonReentrant modifier." }

    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        
        for func in &ctx.functions {
            if !func.external_calls.is_empty() && !func.state_writes.is_empty() {
                let has_modifier = func.modifiers.iter().any(|m| m.contains("nonReentrant") || m.contains("noReentrant"));
                if !has_modifier {
                    findings.push(Finding {
                        detector_id: self.id().to_string(),
                        title: self.title().to_string(),
                        description: self.description().to_string(),
                        severity: self.severity(),
                        confidence: self.confidence(),
                        file: func.loc.file.clone(),
                        line: func.loc.start,
                        contract_name: ctx.contracts.get(func.contract_idx).map(|c| c.name.clone()).unwrap_or_default(),
                        function_name: func.name.clone(),
                        snippet: func.body_source.clone(),
                        remediation: "Use nonReentrant modifier or CEI pattern".to_string(),
                        cwe: None,
                        swc: None,
                    });
                }
            }
        }
        
        findings
    }
}
