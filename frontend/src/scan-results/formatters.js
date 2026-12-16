// Formatting and risk-classification helpers shared by the
// ScanResults components (moved unchanged from ScanResults.jsx).

export function formatNumber(value) {
    return new Intl.NumberFormat().format(
        Number(value || 0)
    );
}


export function formatPercentage(value) {
    return `${Number(value || 0).toFixed(2)}%`;
}


export function getRiskClass(riskBand) {
    if (!riskBand) {
        return "low";
    }

    return String(riskBand).toLowerCase();
}


export function getDependencyTypeLabel(packageData) {
    if (packageData?.direct === true) {
        return "Direct";
    }

    return "Transitive";
}


export function getDependencyTypeClass(packageData) {
    if (packageData?.direct === true) {
        return "direct";
    }

    return "transitive";
}


export function getRiskPriority(riskBand) {
    const priority = {
        Critical: 4,
        High: 3,
        Medium: 2,
        Low: 1,
    };

    return priority[riskBand] || 0;
}


export function getRiskDescription(riskLevel) {
    const descriptions = {
        CRITICAL:
            "Immediate security attention is recommended. The analysis identified a dependency posture with significant potential impact.",
        HIGH:
            "The project contains elevated supply-chain risk indicators that should be investigated and remediated.",
        MEDIUM:
            "The project shows measurable supply-chain exposure that should be reviewed and monitored.",
        LOW:
            "The current analysis shows relatively limited supply-chain exposure based on the available security engines.",
    };

    return (
        descriptions[String(riskLevel || "LOW").toUpperCase()] ||
        descriptions.LOW
    );
}


export function getRiskScoreClass(score) {
    const value = Number(score || 0);

    if (value >= 90) {
        return "critical";
    }

    if (value >= 70) {
        return "high";
    }

    if (value >= 40) {
        return "medium";
    }

    return "low";
}
