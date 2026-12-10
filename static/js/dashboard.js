
// ==========================================
// CYBERSHIELD AI - DASHBOARD JAVASCRIPT
// ==========================================

let predictionChart = null;
let severityChart = null;
let summaryChart = null;

let totalNetworkRecords = 0;


// ==========================================
// 1. HTML ESCAPE FUNCTION
// ==========================================

function escapeHTML(value) {

    return String(value ?? "").replace(/[&<>"']/g, function (character) {

        const entities = {
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
            '"': "&quot;",
            "'": "&#039;"
        };

        return entities[character];

    });

}


// ==========================================
// 2. CHECK SYSTEM STATUS
// ==========================================

async function checkSystemStatus() {

    try {

        const response = await fetch("/health");
        const data = await response.json();

        if (!response.ok) {
            throw new Error("Server health check failed.");
        }

        document.getElementById("status").textContent =
            data.message;

    } catch (error) {

        document.getElementById("status").textContent =
            "Server connection failed.";

        console.error("System status error:", error);

    }

}


// ==========================================
// 3. LOAD DATASET SUMMARY
// ==========================================

async function loadDatasetSummary() {

    try {

        const response = await fetch("/dataset-summary");
        const data = await response.json();

        if (!response.ok) {
            throw new Error("Unable to load dataset summary.");
        }

        totalNetworkRecords = Number(data.total_records);

        document.getElementById("total-traffic").textContent =
            totalNetworkRecords.toLocaleString();

        document.getElementById("threat-count").textContent =
            Number(data.portscan_records).toLocaleString();

        document.getElementById("safe-traffic").textContent =
            Number(data.benign_records).toLocaleString();

    } catch (error) {

        console.error("Dataset summary error:", error);

    }

}


// ==========================================
// 4. LOAD DETECTION HISTORY
// ==========================================

async function loadDetectionHistory() {

    const tableBody =
        document.getElementById("history-table-body");

    const summary =
        document.getElementById("history-summary");

    try {

        const response = await fetch("/detection-history");
        const data = await response.json();

        if (!response.ok) {
            throw new Error(
                data.error || "Unable to load detection history."
            );
        }

        summary.textContent =
            "Total saved detections: " + data.total_detections;

        if (data.history.length === 0) {

            tableBody.innerHTML = `
                <tr>
                    <td colspan="9">No detection records found.</td>
                </tr>
            `;

            return;
        }

        tableBody.innerHTML = data.history.map(record => {

            const riskScore =
                record.risk_score === null ||
                record.risk_score === undefined
                    ? "UNKNOWN"
                    : record.risk_score + " / 100";

            const riskLevel =
                record.risk_level || "UNKNOWN";

            return `
                <tr>
                    <td>${escapeHTML(record.id)}</td>
                    <td>${escapeHTML(record.timestamp)}</td>
                    <td>${escapeHTML(record.prediction)}</td>
                    <td>${escapeHTML(record.actual_label)}</td>
                    <td>${escapeHTML(record.confidence)}%</td>
                    <td>${escapeHTML(record.severity)}</td>
                    <td>${escapeHTML(riskScore)}</td>
                    <td>${escapeHTML(riskLevel)}</td>
                    <td>${escapeHTML(record.status)}</td>
                </tr>
            `;

        }).join("");

    } catch (error) {

        summary.textContent = "Could not load detection history.";

        tableBody.innerHTML = `
            <tr>
                <td colspan="9">Error loading records.</td>
            </tr>
        `;

        console.error("History error:", error);

    }

}


// ==========================================
// 5. LOAD THREAT ANALYTICS
// ==========================================

async function loadAnalytics() {

    const analyticsStatus =
        document.getElementById("analytics-status");

    try {

        const response = await fetch("/analytics");
        const data = await response.json();

        if (!response.ok) {
            throw new Error(
                data.error || "Unable to load analytics."
            );
        }

        document.getElementById("analytics-total").textContent =
            data.total_detections;

        document.getElementById("analytics-benign").textContent =
            data.benign_detections;

        document.getElementById("analytics-threats").textContent =
            data.threat_detections;

        createPredictionChart(data.prediction_distribution);

        createSeverityChart(data.severity_distribution);

        createSummaryChart(
            data.total_detections,
            data.benign_detections,
            data.threat_detections
        );

        analyticsStatus.textContent =
            "Analytics loaded successfully.";

    } catch (error) {

        analyticsStatus.textContent =
            "Unable to load threat analytics.";

        console.error("Analytics error:", error);

    }

}


// ==========================================
// 6. PREDICTION DISTRIBUTION CHART
// ==========================================

function createPredictionChart(distribution) {

    const canvas = document.getElementById("predictionChart");

    const labels = distribution.map(
        item => item.prediction
    );

    const values = distribution.map(
        item => item.count
    );

    if (predictionChart) {
        predictionChart.destroy();
    }

    predictionChart = new Chart(canvas, {

        type: "doughnut",

        data: {

            labels: labels,

            datasets: [{

                label: "Predictions",

                data: values,

                backgroundColor: [
                    "#22c55e",
                    "#ef4444",
                    "#f59e0b"
                ],

                borderWidth: 2,

                borderColor: "#111c33"

            }]

        },

        options: {

            responsive: true,

            maintainAspectRatio: false,

            plugins: {

                legend: {

                    position: "bottom",

                    labels: {
                        color: "#e2e8f0"
                    }

                },

                tooltip: {
                    enabled: true
                }

            }

        }

    });

}


// ==========================================
// 7. THREAT SEVERITY CHART
// ==========================================

function createSeverityChart(distribution) {

    const canvas = document.getElementById("severityChart");

    const severityOrder = ["LOW", "MEDIUM", "HIGH"];

    const counts = severityOrder.map(severity => {

        const record = distribution.find(
            item => item.severity.toUpperCase() === severity
        );

        return record ? record.count : 0;

    });

    if (severityChart) {
        severityChart.destroy();
    }

    severityChart = new Chart(canvas, {

        type: "bar",

        data: {

            labels: severityOrder,

            datasets: [{

                label: "Number of Detections",

                data: counts,

                backgroundColor: [
                    "#22c55e",
                    "#f59e0b",
                    "#ef4444"
                ],

                borderRadius: 6

            }]

        },

        options: {

            responsive: true,

            maintainAspectRatio: false,

            scales: {

                x: {

                    ticks: {
                        color: "#e2e8f0"
                    },

                    grid: {
                        display: false
                    }

                },

                y: {

                    beginAtZero: true,

                    ticks: {
                        color: "#e2e8f0",
                        precision: 0
                    },

                    grid: {
                        color: "#334155"
                    }

                }

            },

            plugins: {

                legend: {

                    labels: {
                        color: "#e2e8f0"
                    }

                }

            }

        }

    });

}


// ==========================================
// 8. DETECTION SUMMARY CHART
// ==========================================

function createSummaryChart(total, benign, threats) {

    const canvas = document.getElementById("summaryChart");

    if (summaryChart) {
        summaryChart.destroy();
    }

    summaryChart = new Chart(canvas, {

        type: "bar",

        data: {

            labels: [
                "Total Detections",
                "Benign Detections",
                "Threat Detections"
            ],

            datasets: [{

                label: "Detection Count",

                data: [
                    total,
                    benign,
                    threats
                ],

                backgroundColor: [
                    "#3b82f6",
                    "#22c55e",
                    "#ef4444"
                ],

                borderRadius: 6

            }]

        },

        options: {

            responsive: true,

            maintainAspectRatio: false,

            scales: {

                x: {

                    ticks: {
                        color: "#e2e8f0"
                    },

                    grid: {
                        display: false
                    }

                },

                y: {

                    beginAtZero: true,

                    ticks: {
                        color: "#e2e8f0",
                        precision: 0
                    },

                    grid: {
                        color: "#334155"
                    }

                }

            },

            plugins: {

                legend: {

                    labels: {
                        color: "#e2e8f0"
                    }

                }

            }

        }

    });

}


// ==========================================
// 9. LOAD THREAT ALERTS
// ==========================================

async function loadThreatAlerts() {

    const tableBody =
        document.getElementById("alerts-table-body");

    const alertsStatus =
        document.getElementById("alerts-status");

    try {

        const response = await fetch("/alerts");
        const data = await response.json();

        if (!response.ok) {

            throw new Error(
                data.error || "Unable to load threat alerts."
            );

        }

        const alerts = data.alerts || [];

        const totalAlerts = alerts.length;

        const openAlerts = alerts.filter(
            alert => alert.status === "OPEN"
        ).length;

        const investigatingAlerts = alerts.filter(
            alert => alert.status === "INVESTIGATING"
        ).length;

        const resolvedAlerts = alerts.filter(
            alert => alert.status === "RESOLVED"
        ).length;

        document.getElementById("alerts-total").textContent =
            totalAlerts;

        document.getElementById("alerts-open").textContent =
            openAlerts;

        document.getElementById("alerts-investigating").textContent =
            investigatingAlerts;

        document.getElementById("alerts-resolved").textContent =
            resolvedAlerts;

        if (alerts.length === 0) {

            tableBody.innerHTML = `
                <tr>
                    <td colspan="9">
                        No security alerts found.
                    </td>
                </tr>
            `;

            alertsStatus.textContent =
                "No HIGH-risk alerts have been generated.";

            return;
        }

        tableBody.innerHTML = alerts.map(alert => {

            let statusColor = "#f59e0b";

            if (alert.status === "INVESTIGATING") {
                statusColor = "#3b82f6";
            }

            if (alert.status === "RESOLVED") {
                statusColor = "#22c55e";
            }

            const actionButtons = getAlertActionButtons(alert);

            return `
                <tr>

                    <td>${escapeHTML(alert.id)}</td>

                    <td>${escapeHTML(alert.detection_id)}</td>

                    <td>${escapeHTML(alert.timestamp)}</td>

                    <td>${escapeHTML(alert.threat_type)}</td>

                    <td>${escapeHTML(alert.risk_score)} / 100</td>

                    <td>
                        <strong style="color:#ef4444;">
                            ${escapeHTML(alert.risk_level)}
                        </strong>
                    </td>

                    <td>${escapeHTML(alert.alert_message)}</td>

                    <td>
                        <strong style="color:${statusColor};">
                            ${escapeHTML(alert.status)}
                        </strong>
                    </td>

                    <td>${actionButtons}</td>

                </tr>
            `;

        }).join("");

        alertsStatus.textContent =
            "Alert history loaded successfully. Total alerts: " +
            totalAlerts;

    } catch (error) {

        alertsStatus.textContent =
            "Unable to load security alerts.";

        tableBody.innerHTML = `
            <tr>
                <td colspan="9">Error loading alerts.</td>
            </tr>
        `;

        console.error("Threat alert error:", error);

    }

}


// ==========================================
// 10. LOAD SECURITY AUDIT LOGS
// ==========================================

async function loadAuditLogs() {

    const tableBody =
        document.getElementById("audit-table-body");

    const auditStatus =
        document.getElementById("audit-status");

    try {

        const response = await fetch("/audit-logs");

        const data = await response.json();

        if (!response.ok) {

            throw new Error(
                data.error || "Unable to load audit logs."
            );

        }

        const logs = data.audit_logs || [];

        const totalEvents = logs.length;

        const threatEvents = logs.filter(log =>
            log.event_type === "THREAT_DETECTED"
        ).length;

        const alertEvents = logs.filter(log =>
            log.event_type === "ALERT_CREATED" ||
            log.event_type === "ALERT_STATUS_CHANGED"
        ).length;

        document.getElementById("audit-total").textContent =
            totalEvents;

        document.getElementById("audit-threats").textContent =
            threatEvents;

        document.getElementById("audit-alerts").textContent =
            alertEvents;

        if (logs.length === 0) {

            tableBody.innerHTML = `
                <tr>
                    <td colspan="7">
                        No audit records found.
                    </td>
                </tr>
            `;

            auditStatus.textContent =
                "No security audit events recorded yet.";

            return;
        }

        tableBody.innerHTML = logs.map(log => {

            return `
                <tr>

                    <td>${escapeHTML(log.id)}</td>

                    <td>${escapeHTML(log.timestamp)}</td>

                    <td>
                        <strong>
                            ${escapeHTML(log.event_type)}
                        </strong>
                    </td>

                    <td>
                        ${escapeHTML(log.description)}
                    </td>

                    <td>
                        ${log.detection_id == null
                            ? "N/A"
                            : escapeHTML(log.detection_id)}
                    </td>

                    <td>
                        ${log.alert_id == null
                            ? "N/A"
                            : escapeHTML(log.alert_id)}
                    </td>

                    <td>
                        ${escapeHTML(log.performed_by)}
                    </td>

                </tr>
            `;

        }).join("");

        auditStatus.textContent =
            "Audit history loaded successfully. Total events: " +
            totalEvents;

    } catch (error) {

        auditStatus.textContent =
            "Unable to load security audit logs.";

        tableBody.innerHTML = `
            <tr>
                <td colspan="7">
                    Error loading audit records.
                </td>
            </tr>
        `;

        console.error("Audit log error:", error);

    }

}


// ==========================================
// 11. GENERATE ALERT ACTION BUTTONS
// ==========================================

function getAlertActionButtons(alert) {

    const alertId = Number(alert.id);

    if (!Number.isSafeInteger(alertId) || alertId <= 0) {
        return "Invalid alert ID";
    }

    if (alert.status === "OPEN") {

        return `

            <button
                type="button"
                class="alert-action-button"
                onclick="updateAlertStatus(${alertId}, 'INVESTIGATING')">

                Investigate

            </button>

            <button
                type="button"
                class="alert-action-button"
                onclick="updateAlertStatus(${alertId}, 'RESOLVED')">

                Resolve

            </button>

        `;

    }

    if (alert.status === "INVESTIGATING") {

        return `

            <button
                type="button"
                class="alert-action-button"
                onclick="updateAlertStatus(${alertId}, 'OPEN')">

                Reopen

            </button>

            <button
                type="button"
                class="alert-action-button"
                onclick="updateAlertStatus(${alertId}, 'RESOLVED')">

                Resolve

            </button>

        `;

    }

    if (alert.status === "RESOLVED") {

        return `

            <button
                type="button"
                class="alert-action-button"
                onclick="updateAlertStatus(${alertId}, 'OPEN')">

                Reopen

            </button>

        `;

    }

    return "No actions available";

}


// ==========================================
// 12. UPDATE ALERT STATUS
// ==========================================

async function updateAlertStatus(alertId, newStatus) {

    try {

        const response = await fetch(
            `/alerts/${alertId}/status`,
            {

                method: "PUT",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({
                    status: newStatus
                })

            }
        );

        const data = await response.json();

        if (!response.ok) {

            throw new Error(
                data.error || "Unable to update alert status."
            );

        }

        alert(data.message);

        await Promise.all([

            loadThreatAlerts(),

            loadAuditLogs()

        ]);

    } catch (error) {

        alert("Alert update failed: " + error.message);

        console.error("Alert update error:", error);

    }

}


// ==========================================
// 13. BUILD SHAP EXPLAINABILITY HTML
// ==========================================

function buildExplainabilityHTML(explainability) {

    if (!explainability || !explainability.available) {

        return `
            <div class="explainability-report">

                <h3>SHAP Explainability</h3>

                <p>
                    SHAP explanation is currently unavailable.
                </p>

                <p>
                    ${escapeHTML(
                        explainability?.message ||
                        "No explanation data was returned."
                    )}
                </p>

            </div>
        `;

    }

    const explainedClass =
        explainability.explained_class || "Unknown";

    const features =
        explainability.top_features || [];

    if (features.length === 0) {

        return `
            <div class="explainability-report">

                <h3>SHAP Explainability</h3>

                <p>No feature contributions are available.</p>

            </div>
        `;

    }

    const featureRows = features.map(item => {

        const shapValue = Number(item.shap_value || 0);

        const contributionColor =
            shapValue >= 0 ? "#22c55e" : "#ef4444";

        const contributionSign =
            shapValue > 0 ? "+" : "";

        return `
            <tr>

                <td>
                    ${escapeHTML(item.feature)}
                </td>

                <td>
                    ${escapeHTML(item.feature_value)}
                </td>

                <td style="color:${contributionColor}; font-weight:bold;">
                    ${contributionSign}${shapValue.toFixed(6)}
                </td>

                <td>
                    ${escapeHTML(item.impact)}
                </td>

            </tr>
        `;

    }).join("");

    return `

        <div class="explainability-report">

            <hr>

            <h2>SHAP Explainability Report</h2>

            <p>
                <strong>Explained Class:</strong>
                ${escapeHTML(explainedClass)}
            </p>

            <p>
                SHAP explains which network traffic features influenced
                the model's prediction for
                <strong>${escapeHTML(explainedClass)}</strong>.
            </p>

            <p>
                Positive SHAP values push the model toward the
                explained class. Negative SHAP values push the
                model away from that class.
            </p>

            <div style="overflow-x:auto;">

                <table class="explainability-table">

                    <thead>

                        <tr>

                            <th>Network Feature</th>

                            <th>Feature Value</th>

                            <th>SHAP Value</th>

                            <th>Effect on Predicted Class</th>

                        </tr>

                    </thead>

                    <tbody>

                        ${featureRows}

                    </tbody>

                </table>

            </div>

            <p>
                <small>
                    SHAP values describe the contribution of features
                    to the model output. They do not independently
                    prove that an attack occurred.
                </small>
            </p>

        </div>

    `;

}


// ==========================================
// 14. CONTROLLED SAMPLE SELECTION
// ==========================================

function toggleCustomSample() {

    const sampleType =
        document.getElementById("sample-type").value;

    const customContainer =
        document.getElementById("custom-sample-container");

    if (sampleType === "custom") {

        customContainer.style.display = "block";

    } else {

        customContainer.style.display = "none";

    }

}


// ==========================================
// 15. RUN THREAT DETECTION
// ==========================================

async function runDetection() {

    const button =
        document.getElementById("detect-button");

    const resultElement =
        document.getElementById("detection-result");

    button.disabled = true;

    button.textContent = "Analyzing Network Traffic...";

    resultElement.textContent =
        "Running threat detection and investigation...";

    try {

        if (totalNetworkRecords <= 0) {
            throw new Error("Dataset is not loaded.");
        }

        // Read the selected sample type.

        const sampleType =
            document.getElementById("sample-type").value;

        let sampleIndex;

        // Random sample selection.

        if (sampleType === "random") {

            sampleIndex =
                Math.floor(Math.random() * totalNetworkRecords);

        }

        // Known BENIGN example.

        else if (sampleType === "benign") {

            sampleIndex = 0;

        }

        // Known PortScan example.

        else if (sampleType === "portscan") {

            sampleIndex = 1449;

        }

        // Custom sample selection.

        else if (sampleType === "custom") {

            const customInput =
                document.getElementById("custom-sample-index").value.trim();

            if (customInput === "") {
                throw new Error("Please enter a sample index.");
            }

            sampleIndex = Number(customInput);

            if (!Number.isInteger(sampleIndex)) {
                throw new Error("Sample index must be a whole number.");
            }

        } else {

            throw new Error("Please select a valid sample type.");

        }

        // Validate sample index.

        if (
            sampleIndex < 0 ||
            sampleIndex >= totalNetworkRecords
        ) {

            throw new Error(
                `Sample index must be between 0 and ${totalNetworkRecords - 1}.`
            );

        }

        const response = await fetch("/demo-detect", {

            method: "POST",

            headers: {
                "Content-Type": "application/json"
            },

            body: JSON.stringify({
                sample_index: sampleIndex
            })

        });

        const data = await response.json();

        if (!response.ok) {

            throw new Error(
                data.error || "Threat detection failed."
            );

        }

        const investigation = data.investigation || {};

        const riskScore =
            data.risk_score ?? investigation.risk_score ?? 0;

        const riskLevel =
            data.risk_level ?? investigation.risk_level ?? "UNKNOWN";

        let riskColor = "#22c55e";

        if (riskLevel === "MEDIUM") {
            riskColor = "#f59e0b";
        } else if (riskLevel === "HIGH") {
            riskColor = "#ef4444";
        }

        const statusColor =
            data.prediction === "PORTSCAN"
                ? "#ef4444"
                : "#22c55e";

        // Render threat indicators.

        const indicatorsHTML =
            (investigation.indicators || []).map(item => `
                <li>${escapeHTML(item)}</li>
            `).join("");

        // Render security recommendations.

        const recommendationsHTML =
            (investigation.recommendations || []).map(item => `
                <li>${escapeHTML(item)}</li>
            `).join("");

        // Render network feature analysis.

        const featureAnalysisHTML =
            (investigation.feature_analysis || []).map(item => `
                <li>${escapeHTML(item)}</li>
            `).join("");

        // Render network observations.

        const networkObservationsHTML =
            (investigation.network_observations || []).map(item => `
                <li>${escapeHTML(item)}</li>
            `).join("");

        // Render SHAP explanation.

        const explainabilityHTML =
            buildExplainabilityHTML(data.explainability);

        // Alert notification.

        let alertMessage = "";

        if (data.alert_created) {

            alertMessage = `
                <p style="color:#ef4444; font-weight:bold;">
                    HIGH-RISK SECURITY ALERT CREATED!
                    Alert ID: ${escapeHTML(data.alert_id)}
                </p>
            `;

        }

        // DISPLAY COMPLETE INVESTIGATION REPORT

        resultElement.innerHTML = `

            <div class="detection-report">

                <h2 style="color:${statusColor}">
                    ${escapeHTML(data.status)}
                </h2>

                <p>
                    <strong>Prediction:</strong>
                    ${escapeHTML(data.prediction)}
                </p>

                <p>
                    <strong>Model Confidence:</strong>
                    ${escapeHTML(data.confidence)}%
                </p>

                <p>
                    <strong>Dataset Sample:</strong>
                    ${escapeHTML(data.sample_index)}
                </p>

                <p>
                    <strong>Actual Dataset Label:</strong>
                    ${escapeHTML(data.actual_label)}
                </p>

                <p>
                    <strong>Mode:</strong>
                    ${escapeHTML(data.mode)}
                </p>

                <hr>

                <h2>AI Investigation Report</h2>

                <p>
                    <strong>Threat Name:</strong>
                    ${escapeHTML(
                        investigation.threat_name || "Not available"
                    )}
                </p>

                <p>
                    <strong>Threat Severity:</strong>
                    ${escapeHTML(investigation.severity || "UNKNOWN")}
                </p>

                <p>
                    <strong>Risk Score:</strong>

                    <span style="color:${riskColor}; font-weight:bold;">
                        ${escapeHTML(riskScore)} / 100
                    </span>
                </p>

                <p>
                    <strong>Risk Level:</strong>

                    <span style="color:${riskColor}; font-weight:bold;">
                        ${escapeHTML(riskLevel)}
                    </span>
                </p>

                <hr>

                ${alertMessage}

                <h3>Investigation Summary</h3>

                <p>
                    ${escapeHTML(
                        investigation.summary || "No summary available."
                    )}
                </p>

                <h3>Threat Objective</h3>

                <p>
                    ${escapeHTML(
                        investigation.threat_objective || "Not available."
                    )}
                </p>

                <h3>Threat Indicators</h3>

                <ul>
                    ${indicatorsHTML || "<li>No indicators available.</li>"}
                </ul>

                <hr>

                <h3>Network Feature Analysis</h3>

                <ul>
                    ${featureAnalysisHTML ||
                        "<li>No feature analysis available.</li>"}
                </ul>

                <h3>Network Observations</h3>

                <ul>
                    ${networkObservationsHTML ||
                        "<li>No network observations available.</li>"}
                </ul>

                <hr>

                <h3>Security Recommendations</h3>

                <ul>
                    ${recommendationsHTML ||
                        "<li>No recommendations available.</li>"}
                </ul>

                ${explainabilityHTML}

                <p class="saved-message">
                    Detection record saved to database.
                </p>

            </div>

        `;

        // Refresh dashboard information.

        await Promise.all([

            loadDetectionHistory(),

            loadAnalytics(),

            loadThreatAlerts(),

            loadAuditLogs()

        ]);

    } catch (error) {

        resultElement.textContent =
            "Error: " + error.message;

        console.error("Detection error:", error);

    } finally {

        button.disabled = false;

        button.textContent = "Run Threat Detection";

    }

}


// ==========================================
// 16. INITIALIZE DASHBOARD
// ==========================================

document.addEventListener("DOMContentLoaded", function () {

    checkSystemStatus();

    loadDatasetSummary();

    loadDetectionHistory();

    loadAnalytics();

    loadThreatAlerts();

    loadAuditLogs();

});
