import {
    Chart as ChartJS,
    ArcElement,
    Tooltip,
    Legend,
    CategoryScale,
    LinearScale,
    BarElement,
} from "chart.js";


// ============================================================
// CHART.JS REGISTRATION
// ============================================================

ChartJS.register(
    ArcElement,
    Tooltip,
    Legend,
    CategoryScale,
    LinearScale,
    BarElement
);


// ============================================================
// CHART DATA AND OPTIONS
// ============================================================

// Bar chart (top packages by Blast Radius) and risk doughnut.
export function buildChartConfig({
    criticalCount,
    highCount,
    mediumCount,
    lowCount,
    topDependencies,
}) {

    const topPackageLabels =
        topDependencies
            .slice(0, 8)
            .map(
                (pkg) =>
                    pkg.package ||
                    "Unknown"
            );

    const topPackageValues =
        topDependencies
            .slice(0, 8)
            .map(
                (pkg) =>
                    Number(
                        pkg.blast_radius || 0
                    )
            );

    const barChartData = {
        labels: topPackageLabels,

        datasets: [
            {
                label: "Blast Radius (%)",

                data: topPackageValues,

                backgroundColor:
                    topPackageValues.map(
                        (val) => {

                            if (val > 50) {
                                return "rgba(255, 77, 109, 0.65)";
                            }

                            if (val >= 30) {
                                return "rgba(245, 158, 11, 0.65)";
                            }

                            if (val >= 10) {
                                return "rgba(56, 189, 248, 0.65)";
                            }

                            return "rgba(16, 185, 129, 0.65)";
                        }
                    ),

                borderColor:
                    topPackageValues.map(
                        (val) => {

                            if (val > 50) {
                                return "#ff4d6d";
                            }

                            if (val >= 30) {
                                return "#f59e0b";
                            }

                            if (val >= 10) {
                                return "#38bdf8";
                            }

                            return "#10b981";
                        }
                    ),

                borderWidth: 1.5,
                borderRadius: 6,
            },
        ],
    };


    const barChartOptions = {
        responsive: true,
        maintainAspectRatio: false,

        plugins: {
            legend: {
                display: false,
            },

            tooltip: {
                backgroundColor:
                    "rgba(8, 16, 30, 0.95)",

                titleColor: "#ffffff",

                bodyColor: "#38bdf8",

                borderColor:
                    "rgba(0, 217, 255, 0.3)",

                borderWidth: 1,

                padding: 10,

                cornerRadius: 8,

                callbacks: {
                    label: (context) =>
                        ` Blast Radius: ${Number(
                            context.raw || 0
                        ).toFixed(2)}%`,
                },
            },
        },

        scales: {
            y: {
                beginAtZero: true,
                max: 100,

                grid: {
                    color:
                        "rgba(255, 255, 255, 0.05)",
                },

                ticks: {
                    color: "#72859a",

                    font: {
                        family:
                            "'JetBrains Mono', monospace",
                        size: 10,
                    },

                    callback: (value) =>
                        `${value}%`,
                },
            },

            x: {
                grid: {
                    display: false,
                },

                ticks: {
                    color: "#9db0c2",

                    font: {
                        family:
                            "'JetBrains Mono', monospace",
                        size: 10,
                    },

                    maxRotation: 40,
                    minRotation: 0,
                },
            },
        },
    };


    // ========================================================
    // RISK DOUGHNUT DATA
    // ========================================================

    const doughnutData = {
        labels: [
            "Critical",
            "High",
            "Medium",
            "Low",
        ],

        datasets: [
            {
                data: [
                    criticalCount,
                    highCount,
                    mediumCount,
                    lowCount,
                ],

                backgroundColor: [
                    "#ff4d6d",
                    "#f59e0b",
                    "#38bdf8",
                    "#10b981",
                ],

                borderColor: [
                    "rgba(10, 18, 30, 0.9)",
                    "rgba(10, 18, 30, 0.9)",
                    "rgba(10, 18, 30, 0.9)",
                    "rgba(10, 18, 30, 0.9)",
                ],

                borderWidth: 3,

                hoverOffset: 6,
            },
        ],
    };


    const doughnutOptions = {
        responsive: true,

        maintainAspectRatio: false,

        cutout: "70%",

        plugins: {
            legend: {
                position: "bottom",

                labels: {
                    color: "#9db0c2",

                    font: {
                        family:
                            "'Inter', sans-serif",
                        size: 11,
                        weight: "600",
                    },

                    padding: 14,

                    usePointStyle: true,

                    pointStyle: "circle",
                },
            },

            tooltip: {
                backgroundColor:
                    "rgba(8, 16, 30, 0.95)",

                titleColor: "#ffffff",

                bodyColor: "#e2ecf5",

                borderColor:
                    "rgba(0, 217, 255, 0.3)",

                borderWidth: 1,

                padding: 10,

                cornerRadius: 8,

                callbacks: {
                    label: (context) =>
                        ` ${context.label}: ${context.raw} packages`,
                },
            },
        },
    };

    return {
        topPackageLabels,
        topPackageValues,
        barChartData,
        barChartOptions,
        doughnutData,
        doughnutOptions,
    };
}
