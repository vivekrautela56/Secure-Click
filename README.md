# SecureClick – Phishing URL Detector

A browser extension that provides real-time phishing detection using a hybrid approach combining heuristic rules, machine learning models, and blacklist/whitelist checks.

## Features

- **Real-time Detection**: Automatically scans URLs as you browse
- **Hybrid Classification**: Combines heuristics, ML models, and curated lists
- **Interstitial Warnings**: Blocks phishing sites and warns about suspicious ones
- **Dashboard**: View scan history with filtering and PDF export
- **Popup Interface**: Quick status check for current tab
- **Local API**: Flask backend for ML predictions and data storage

## Architecture

### Backend API (`api/`)
- **Flask Application** (`app.py`): REST API with CORS support
- **Machine Learning** (`model.py`): Random Forest classifier (trainable on real datasets)
- **Database** (`database.py`): SQLite storage for scan history
- **Utilities** (`utils.py`): Feature extraction, heuristics, and list management

### Browser Extension (`extension/`)
- **Manifest V3** (`manifest.json`): Extension configuration
- **Service Worker** (`background.js`): Handles web request interception and classification
- **Classifier** (`classifier.js`): Core detection logic with fallback mechanisms
- **UI Components**:
  - Popup (`popup.html/js`): Current tab status with confidence gauge
  - Dashboard (`dashboard.html/js`): Scan history with PDF export
  - Interstitials (`block.html`, `warning.html`): Site blocking/warning pages

## Installation

### Prerequisites
- Python 3.8+
- Node.js (for extension development)
- Chrome/Edge browser (Manifest V3 compatible)

### Backend Setup

1. **Install Dependencies**
   ```bash
   cd api
   pip install -r requirements.txt
   ```

2. **Initialize Database**
   ```bash
   python app.py
   ```
   The database (`scans.db`) will be created automatically.

3. **Run API Server**
   ```bash
   python app.py
   ```
   Server runs on `http://127.0.0.1:5000`

### Extension Setup

1. **Load Extension**
   - Open Chrome/Edge
   - Navigate to `chrome://extensions/` or `edge://extensions/`
   - Enable "Developer mode"
   - Click "Load unpacked"
   - Select the `extension/` directory

2. **Verify Installation**
   - Extension icon should appear in toolbar
   - Click to open popup and check status

## Usage

### Basic Operation
1. Browse normally - extension automatically scans URLs
2. **Safe sites**: No interruption
3. **Suspicious sites**: Warning interstitial with option to proceed
4. **Phishing sites**: Blocking interstitial with go-back option

### Dashboard
- Click "Open Dashboard" in popup or access via extension options
- View recent scans with filtering
- Export scan reports as PDF

### API Endpoints

#### POST `/predict`
Predict phishing status for a URL.

**Request:**
```json
{
  "url": "https://example.com"
}
```

**Response:**
```json
{
  "status": "Safe|Suspicious|Phishing",
  "confidence": 0.0,
  "reason": "heuristics|remote-ml|blacklist"
}
```

#### GET `/history`
Retrieve recent scan history.

**Response:**
```json
[
  {
    "url": "https://example.com",
    "status": "Safe",
    "confidence": 0.123,
    "timestamp": "2024-01-01T12:00:00",
    "features": {...},
    "reason": "heuristics"
  }
]
```

## Classification Logic

### Detection Methods (in order of precedence)

1. **Whitelist/Blacklist**: Immediate classification for known safe/malicious domains
2. **Machine Learning**: Random Forest model trained on URL features
3. **Heuristics**: Rule-based scoring system

### Confidence Scoring
- **0.0-0.49**: Safe
- **0.5-0.99**: Suspicious
- **1.0**: Phishing

### Features Extracted
- URL length and domain length
- Character counts (dots, hyphens, at-signs, etc.)
- HTTPS presence and IP addresses
- Subdomain count and suspicious keywords
- Encoding and query parameters

## Development

### Training ML Model
```python
from api.model import train_model
model = train_model()
```

### Adding Blacklist/Whitelist Entries
Edit `api/utils.py`:
```python
BLACKLIST = ["maliciousdomain.com"]
WHITELIST = ["trusteddomain.com"]
```

### Extension Permissions
- `webRequest`: Intercept navigation requests
- `tabs`: Manage tab updates and history
- `storage`: Persist temporary allowlist and settings

## Security Considerations

- Extension uses Manifest V3 for enhanced security
- Local API prevents external data exposure
- Temporary allowlist for user override
- No external script dependencies (jsPDF bundled locally)

## Limitations

- ML model uses dummy data (replace with real phishing datasets)
- Heuristics are basic rules (expand for better coverage)
- Blacklist/whitelist are static (consider dynamic updates)
- No domain age or external API integration yet

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make changes with proper testing
4. Submit a pull request

## License

MIT License - see LICENSE file for details

## Disclaimer

This tool provides additional security but is not foolproof. Always exercise caution when browsing and verify suspicious sites through multiple sources.
