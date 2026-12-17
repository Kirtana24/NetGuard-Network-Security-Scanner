# NetGuard – Network Security Scanner

A Python-based web application for scanning network ports, identifying running services, and providing preliminary security risk assessments through an interactive dashboard.

## About the Project

NetGuard is a network security scanning tool developed using Python and Flask. It allows users to scan a specified private IPv4 address within a selected TCP port range, identify open and closed ports, detect commonly associated services, and view basic security risk indicators.

The application also maintains scan history and provides downloadable reports, helping users understand potential network exposure and improve their basic network security awareness.

## Features

- **TCP Port Scanning:** Scans a specified range of TCP ports on an authorized target.
- **Port Status Detection:** Identifies ports as Open, Closed, or Error.
- **Service Identification:** Detects commonly associated services using port numbers.
- **Risk Assessment:** Categorizes selected ports into High, Medium, and Low preliminary risk levels.
- **Security Recommendations:** Provides basic recommendations based on identified port risks.
- **Interactive Dashboard:** Displays scan statistics and risk summaries.
- **Scan History:** Stores previous scan records using SQLite.
- **Search and Filtering:** Filters scan results by port, service, status, and risk level.
- **CSV Export:** Allows users to download scan results in CSV format.
- **PDF Reports:** Generates downloadable PDF reports for individual scans.

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Backend programming |
| Flask | Web application framework |
| HTML | Webpage structure |
| CSS | Styling and user interface |
| JavaScript | Search and filtering functionality |
| SQLite | Database and scan history |
| Socket | TCP port scanning |
| ReportLab | PDF report generation |

## Project Structure

```text
Network_Security_Scanner/
│
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
│
├── netguard.db
│
├── static/
│   └── style.css
│
└── templates/
    ├── index.html
    ├── history.html
    └── report.html
```

**Note:** `netguard.db` is generated locally when the application runs and is excluded from GitHub through `.gitignore`.

## Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/Kirtana24/NetGuard-Network-Security-Scanner.git
```

### 2. Navigate to the Project Directory

```bash
cd NetGuard-Network-Security-Scanner
```

### 3. Create a Virtual Environment

```bash
python -m venv venv
```

### 4. Activate the Virtual Environment

For Windows PowerShell:

```bash
venv\Scripts\Activate
```

### 5. Install Dependencies

```bash
pip install -r requirements.txt
```

### 6. Run the Application

```bash
python app.py
```

### 7. Open the Application

Open your browser and visit:

```text
http://127.0.0.1:5000
```

### How to Use

## Access the Application

After starting the Flask application using:

```bash
python app.py
```
Open your web browser and visit:

**http://127.0.0.1:5000/**

The application will be accessible locally while the Flask server is running.

1. Open the NetGuard web application.
2. Enter an authorized private IPv4 address.
3. Specify the starting and ending TCP port numbers.
4. Click the scan button to begin scanning.
5. View the detected port statuses and service information.
6. Review the preliminary risk assessment and security recommendations.
7. Access previous scans through the scan history section.
8. Export individual scan results as CSV or PDF reports.

## Risk Assessment Methodology

NetGuard uses a basic port-based heuristic to categorize potential exposure.

| Risk Level | Example Ports |
|---|---|
| High | 21, 23, 445, 3389 |
| Medium | 80, 8080, 3306, 5432 |
| Low | Other scanned ports |

**Important:** These categories are preliminary indicators based on port numbers. An open port does not automatically indicate a vulnerability. Actual security assessment requires service version detection, configuration analysis, and vulnerability verification.

## Future Enhancements

- Service version detection and banner grabbing.
- Integration with vulnerability databases such as CVE/NVD.
- Advanced vulnerability assessment.
- Concurrent port scanning for improved performance.
- Graphical analytics and scan comparison.
- Enhanced security recommendations.
- User authentication and role-based access control.

## Disclaimer

NetGuard is developed for educational purposes and authorized network security testing only. Users should scan only systems they own or have explicit permission to assess. The application provides preliminary security indicators and should not be considered a replacement for professional vulnerability assessment tools.

## Author

**Kirtana Minoy**  

## License

This project is intended for educational and learning purposes.
