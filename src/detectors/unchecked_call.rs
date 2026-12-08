// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
use crate::context::WorkspaceContext;
use crate::detectors::{Detector, Finding, Severity, Confidence};

pub struct UncheckedCallDetector;

impl Detector for UncheckedCallDetector {
    fn id(&self) -> &str { "UNCHECKED_CALL" }
    fn title(&self) -> &str { "Unchecked Call" }
    fn severity(&self) -> Severity { Severity::High }
    fn confidence(&self) -> Confidence { Confidence::High }
    fn description(&self) -> &str { "Function body contains .call but the return value is not checked." }

    fn detect(&self, ctx: &WorkspaceContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        
        for func in &ctx.functions {
            if (func.body_source.contains(".call{") || func.body_source.contains(".call(")) && 
               !(func.body_source.contains("require(success") || func.body_source.contains("if (!success") || func.body_source.contains("if(!success")) {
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
                    remediation: "Check return value".to_string(),
                    cwe: None,
                    swc: None,
                });
            }
        }
        
        findings
    }
}
