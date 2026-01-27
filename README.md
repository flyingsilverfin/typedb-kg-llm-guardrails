# Schema-Guided Generation

**Using TypeDB as a Semantic Guardrail for LLM-Populated Knowledge Graphs**

[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10+-green.svg)](https://python.org)

## Overview

This project demonstrates how TypeDB's strong, polymorphic type system can act as a **semantic compiler** for LLM-generated data. Instead of just validating JSON syntax, TypeDB validates the *logic* of data before it enters the knowledge graph.

The key innovation is a **self-healing pipeline** where:
1. An LLM extracts structured CTI (Cyber Threat Intelligence) data from unstructured reports
2. TypeDB's schema validates the extracted data
3. Schema violations are fed back to the LLM
4. The LLM self-corrects its output based on the semantic error messages

## The Problem: Structure Hallucination

LLMs are excellent at extracting information but terrible at maintaining strict structural integrity. They frequently:
- Create entities of invalid types (e.g., "person" instead of "threat-actor")
- Create relationships between incompatible entity types
- Violate cardinality constraints
- Use invalid enum values

Traditional JSON schema validation catches syntax errors but misses **semantic errors** - violations of domain logic.

## The Solution: TypeDB as Semantic Guardrail

```
┌─────────────────┐     ┌──────────────────┐     ┌─────────────────┐
│  Unstructured   │     │   LLM Extractor  │     │     TypeDB      │
│  CTI Reports    │────▶│   (GPT-4/Claude) │────▶│  Schema Guard   │
└─────────────────┘     └────────┬─────────┘     └────────┬────────┘
                                 │                        │
                                 │    ┌───────────────────┘
                                 │    │ Error: "person cannot
                                 │    │ play role 'author'"
                                 │    ▼
                        ┌────────┴─────────┐
                        │  Self-Correction │
                        └──────────────────┘
```

TypeDB enforces constraints like:
- Only `threat-actor` entities can author malware
- Campaigns can only be attributed to threat actors
- Indicators must have required fields like `pattern` and `valid-from`

When the LLM produces invalid data, TypeDB provides **semantically meaningful error messages** that the LLM can understand and use to correct itself.

## Quick Start

### Prerequisites

- Python 3.10+
- TypeDB Core or Cloud (running on localhost:1729)
- OpenAI or Anthropic API key

### Installation

```bash
# Clone the repository
git clone https://github.com/your-org/schema-guided-generation.git
cd schema-guided-generation

# Install dependencies
pip install -e .

# Or use pip with requirements
pip install -r requirements.txt
```

### Configuration

Copy the example environment file and add your API keys:

```bash
cp .env.example .env
```

Edit `.env`:
```bash
LLM_PROVIDER=openai  # or 'anthropic'
OPENAI_API_KEY=your-key-here
# ANTHROPIC_API_KEY=your-key-here

TYPEDB_HOST=localhost
TYPEDB_PORT=1729
TYPEDB_DATABASE=cti
```

### Running the Demo

```bash
# 1. Set up the database with schema
python -m src.main setup

# 2. Run the full demo
python -m src.main demo --verbose

# 3. Or process a single report
python -m src.main ingest samples/reports/apt_campaign_report.txt --verbose
```

## Usage

### CLI Commands

```bash
# Set up database with schema
sgg setup

# Process a CTI report
sgg ingest path/to/report.txt

# Run demo with all sample reports
sgg demo

# Extract without database (for testing)
sgg extract "APT28 deployed the X-Agent malware..."

# Check configuration
sgg check
```

### CLI Options

**Global options:**
- `--verbose, -v`: Enable detailed output showing TypeQL queries, validation results, and error details

**Ingest options:**
- `--max-corrections, -m N`: Maximum LLM correction attempts (default: 3)
- `--dry-run, -n`: Validate without inserting into database
- `--verbose, -v`: Show generated queries, all validation results, and retry details

**Setup options:**
- `--keep-existing, -k`: Preserve existing database (default: drop and recreate)

#### Verbose Output

With `--verbose`, you'll see complete, untruncated output:
- **Full TypeQL queries** for every entity and relationship
- **Validation results** for each query with complete query text
- **All error details** including full error messages and failing queries
- **All validation errors** (not just the first one)
- **Correction attempts** with before/after extraction states
- **Retry progress** showing which fixes were automatic vs LLM-generated

Example:
```bash
python -m src.main ingest report.txt --verbose --dry-run
```

### Programmatic Usage

```python
from src.pipeline.self_healing import SelfHealingPipeline

# Initialize the pipeline
pipeline = SelfHealingPipeline()

# Set up the database
pipeline.setup_database()

# Process a report
result = pipeline.process("""
    The threat actor APT28 has been deploying a new malware called
    NightShade to target defense contractors...
""")

print(f"Inserted {result.entities_inserted} entities")
print(f"Corrections needed: {len(result.correction_attempts)}")
```

## Project Structure

```
schema-guided-generation/
├── schema/
│   ├── cti_schema.tql       # TypeQL schema definition
│   └── schema_docs.md       # Schema docs for LLM prompts
├── src/
│   ├── config.py            # Configuration management
│   ├── llm/
│   │   ├── providers.py     # OpenAI/Anthropic abstraction
│   │   ├── extractor.py     # CTI extraction chain
│   │   └── corrector.py     # Error correction chain
│   ├── typedb/
│   │   ├── client.py        # TypeDB connection wrapper
│   │   ├── query_builder.py # TypeQL query generation
│   │   └── validator.py     # Schema validation
│   ├── pipeline/
│   │   └── self_healing.py  # Main orchestration
│   └── main.py              # CLI entry point
├── samples/
│   └── reports/             # Sample CTI reports
├── tests/                   # Test suite
└── README.md
```

## Schema Design

The CTI schema models threat intelligence concepts with strict type constraints:

### Entity Types
- `threat-actor` - Adversaries (individuals, groups, nations)
- `malware` - Malicious software
- `campaign` - Coordinated attack operations
- `attack-pattern` - TTPs (Tactics, Techniques, Procedures)
- `indicator` - Detection patterns (IOCs)
- `infrastructure` - C2 servers, hosting
- `vulnerability` - CVEs and security flaws
- `identity` - Victims (organizations, individuals)

### Key Constraints

```typeql
# Only threat-actors can author malware
relation authored-by,
    relates author,
    relates creation;

threat-actor plays authored-by:author;
malware plays authored-by:creation;
```

This constraint catches errors like:
```
❌ LLM Output: "John Smith created the malware"
   → Creates: person --authored-by--> malware
   → Error: "person cannot play role 'author'"

✅ Corrected: "Threat actor 'John Smith' created the malware"
   → Creates: threat-actor --authored-by--> malware
   → Success!
```

## Demo Scenario

The demo shows the self-healing loop in action:

1. **Input**: Unstructured report mentioning "hacker Viktor Petrov created the NightShade malware"

2. **Initial Extraction**: LLM creates:
   - `person(Viktor Petrov)` --authored-by--> `malware(NightShade)`

3. **Schema Rejection**: TypeDB rejects with:
   > "Entity of type 'person' cannot play role 'author' in relation 'authored-by'"

4. **Feedback to LLM**: Error message explains the constraint

5. **Self-Correction**: LLM realizes the error and creates:
   - `threat-actor(Viktor Petrov)` --authored-by--> `malware(NightShade)`

6. **Success**: TypeDB accepts the corrected data

## Testing

```bash
# Run all tests
pytest

# Run with coverage
pytest --cov=src

# Run specific test file
pytest tests/test_query_builder.py -v
```

## Conference Demo

This project is a demonstration built for **[KGConf 2026](https://www.knowledgegraph.tech/)** accompanying the talk:

**"Stop Hallucinating Graph Structures: Using TypeDB's Strong Typing to Enforce LLM Data Integrity"**

It is designed to demonstrate that a strongly-typed graph database (TypeDB) can serve as a semantic guardrail for LLM-generated knowledge graph data — catching not just syntactic errors but *logical* errors like invalid entity types and incompatible relationships. The self-healing pipeline shows how schema violation messages can be fed back to the LLM to autonomously correct its output without human intervention.

Key takeaways:
1. Why JSON schema validation is insufficient for graph data
2. How TypeDB's relationship-first model differs from RDF for data integrity
3. Using database errors as "prompt engineering" for self-correction
4. Practical patterns for building hallucination-proof knowledge pipelines

## Contributing

Contributions welcome! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## License

Apache License 2.0 - see [LICENSE](LICENSE) for details.

## Sample Data Attribution

The sample CTI reports in this project are derived from publicly available threat intelligence sources. The synthetic reports are inspired by real-world APT analysis, including:

- **APT1 Report**: The foundational threat intelligence in `apt_campaign_report.txt` is based on Mandiant's landmark APT1 report.
  - Source: [APTnotes Repository](https://github.com/kbandla/APTnotes)
  - Original Report: [Mandiant_APT1_Report.pdf](https://github.com/kbandla/APTnotes/blob/master/2013/Mandiant_APT1_Report.pdf)
  - Credit: Mandiant (now part of Google Cloud)

The [APTnotes](https://github.com/kbandla/APTnotes) repository, maintained by [@kbandla](https://github.com/kbandla), is an invaluable collection of publicly available APT-related documents and notes. We gratefully acknowledge this resource for providing reference material for generating realistic CTI samples.

## Acknowledgments

- [TypeDB](https://typedb.com) for the polymorphic database
- [LangChain](https://langchain.com) for LLM orchestration
- [APTnotes](https://github.com/kbandla/APTnotes) for curating public threat intelligence reports
- The STIX/TAXII standards for CTI data modeling inspiration
