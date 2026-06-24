"""
Plagiarism Detection Utility
Compares code submissions for similarity using token-based and structural analysis.
"""

import re
from typing import List, Dict, Tuple, Optional
import difflib


def normalize_code(code: str, language: str) -> str:
    """
    Normalize code by removing comments, extra whitespace, and standardizing formatting.
    """
    if not code:
        return ""
    
    # Remove comments based on language
    if language in ["python"]:
        # Remove Python comments
        code = re.sub(r'#.*$', '', code, flags=re.MULTILINE)
        code = re.sub(r'""".*?"""', '', code, flags=re.DOTALL)
        code = re.sub(r"'''.*?'''", '', code, flags=re.DOTALL)
    elif language in ["c", "cpp", "java"]:
        # Remove C/C++/Java comments
        code = re.sub(r'//.*$', '', code, flags=re.MULTILINE)
        code = re.sub(r'/\*.*?\*/', '', code, flags=re.DOTALL)
    
    # Normalize whitespace
    code = re.sub(r'\s+', ' ', code)
    code = code.strip()
    
    return code


def tokenize_code(code: str, language: str) -> List[str]:
    """
    Tokenize code into meaningful tokens for comparison.
    """
    normalized = normalize_code(code, language)
    
    # Language-specific tokenization
    if language in ["python"]:
        # Python tokens: keywords, operators, identifiers, literals
        tokens = re.findall(r'\b(def|class|if|else|elif|for|while|try|except|finally|with|as|import|from|return|yield|lambda|and|or|not|in|is|True|False|None)\b|[a-zA-Z_][a-zA-Z0-9_]*|[+\-*/%=<>!&|^~]+|[{}()\[\],.:;@]', normalized)
    elif language in ["c", "cpp", "java"]:
        # C/C++/Java tokens
        tokens = re.findall(r'\b(int|float|double|char|void|if|else|for|while|do|switch|case|break|continue|return|struct|class|public|private|protected|static|const|void|main|printf|scanf|cout|cin|System\.out\.println)\b|[a-zA-Z_][a-zA-Z0-9_]*|[+\-*/%=<>!&|^~]+|[{}()\[\],.;]', normalized)
    else:
        # Generic tokenization
        tokens = re.findall(r'[a-zA-Z_][a-zA-Z0-9_]*|[+\-*/%=<>!&|^~]+|[{}()\[\],.;]', normalized)
    
    return [t for t in tokens if t.strip()]


def get_ngrams(tokens: List[str], n: int = 3) -> List[Tuple[str, ...]]:
    """Generate n-grams from token list."""
    return [tuple(tokens[i:i+n]) for i in range(len(tokens) - n + 1)]


def jaccard_similarity(set1: set, set2: set) -> float:
    """Calculate Jaccard similarity between two sets."""
    if not set1 and not set2:
        return 1.0
    if not set1 or not set2:
        return 0.0
    intersection = len(set1 & set2)
    union = len(set1 | set2)
    return intersection / union if union > 0 else 0.0


def token_based_similarity(code1: str, code2: str, language: str, n: int = 3) -> float:
    """
    Calculate similarity using token n-grams (similar to MOSS approach).
    """
    tokens1 = tokenize_code(code1, language)
    tokens2 = tokenize_code(code2, language)
    
    if not tokens1 or not tokens2:
        return 0.0
    
    ngrams1 = set(get_ngrams(tokens1, n))
    ngrams2 = set(get_ngrams(tokens2, n))
    
    return jaccard_similarity(ngrams1, ngrams2)


def lcs_similarity(code1: str, code2: str, language: str) -> float:
    """
    Calculate similarity using Longest Common Subsequence of tokens.
    """
    tokens1 = tokenize_code(code1, language)
    tokens2 = tokenize_code(code2, language)
    
    if not tokens1 or not tokens2:
        return 0.0
    
    # Use difflib for LCS
    matcher = difflib.SequenceMatcher(None, tokens1, tokens2)
    lcs_length = sum(block.size for block in matcher.get_matching_blocks())
    max_length = max(len(tokens1), len(tokens2))
    
    return lcs_length / max_length if max_length > 0 else 0.0


def structural_similarity(code1: str, code2: str, language: str) -> float:
    """
    Calculate structural similarity by comparing control flow structures.
    """
    # Extract structural keywords
    struct_keywords = {
        "python": ["if", "else", "elif", "for", "while", "try", "except", "finally", "with", "def", "class", "return"],
        "c": ["if", "else", "for", "while", "do", "switch", "case", "break", "continue", "return", "struct"],
        "cpp": ["if", "else", "for", "while", "do", "switch", "case", "break", "continue", "return", "class", "struct", "try", "catch"],
        "java": ["if", "else", "for", "while", "do", "switch", "case", "break", "continue", "return", "class", "interface", "try", "catch", "finally"]
    }
    
    keywords = struct_keywords.get(language, struct_keywords["python"])
    
    def extract_structure(code: str) -> List[str]:
        normalized = normalize_code(code, language)
        return [kw for kw in keywords if re.search(rf'\b{kw}\b', normalized)]
    
    struct1 = extract_structure(code1)
    struct2 = extract_structure(code2)
    
    if not struct1 and not struct2:
        return 1.0
    if not struct1 or not struct2:
        return 0.0
    
    return jaccard_similarity(set(struct1), set(struct2))


def variable_name_similarity(code1: str, code2: str, language: str) -> float:
    """
    Compare variable/function naming patterns (detects renaming).
    """
    # Extract identifiers (variable names, function names)
    if language in ["python"]:
        identifiers1 = re.findall(r'\b([a-zA-Z_][a-zA-Z0-9_]*)\b\s*(?=\=|\(|\[|\:)', code1)
        identifiers2 = re.findall(r'\b([a-zA-Z_][a-zA-Z0-9_]*)\b\s*(?=\=|\(|\[|\:)', code2)
    else:
        identifiers1 = re.findall(r'\b([a-zA-Z_][a-zA-Z0-9_]*)\b\s*(?=\=|\(|\[)', code1)
        identifiers2 = re.findall(r'\b([a-zA-Z_][a-zA-Z0-9_]*)\b\s*(?=\=|\(|\[)', code2)
    
    # Filter out keywords
    keywords = {"if", "else", "for", "while", "return", "def", "class", "int", "float", "double", "char", "void", "main", "print", "printf", "cout", "cin"}
    identifiers1 = [identifier for identifier in identifiers1 if identifier not in keywords]
    identifiers2 = [identifier for identifier in identifiers2 if identifier not in keywords]
    
    if not identifiers1 or not identifiers2:
        return 0.0
    
    set1 = set(identifiers1)
    set2 = set(identifiers2)
    return jaccard_similarity(set1, set2)


def calculate_similarity(code1: str, code2: str, language: str) -> Dict[str, float]:
    """
    Calculate comprehensive similarity between two code submissions.
    Returns a dictionary with different similarity metrics.
    """
    if not code1 or not code2:
        return {
            "token_similarity": 0.0,
            "lcs_similarity": 0.0,
            "structural_similarity": 0.0,
            "overall_similarity": 0.0
        }
    
    token_sim = token_based_similarity(code1, code2, language)
    lcs_sim = lcs_similarity(code1, code2, language)
    struct_sim = structural_similarity(code1, code2, language)
    name_sim = variable_name_similarity(code1, code2, language)
    
    # Weighted overall similarity
    overall = (token_sim * 0.45) + (lcs_sim * 0.25) + (struct_sim * 0.2) + (name_sim * 0.1)
    
    return {
        "token_similarity": round(token_sim, 4),
        "lcs_similarity": round(lcs_sim, 4),
        "structural_similarity": round(struct_sim, 4),
        "variable_name_similarity": round(name_sim, 4),
        "overall_similarity": round(overall, 4)
    }


def detect_plagiarism_in_test(test_id: str, question_id: Optional[str] = None, 
                              threshold: float = 0.7) -> List[Dict]:
    """
    Detect plagiarism among submissions for a test (or specific question).
    Returns list of suspicious pairs with similarity scores.
    """
    from firebase_admin import db
    
    # Get all submissions for the test
    all_subs = db.reference("/submissions").get() or {}
    
    # Filter submissions for this test
    test_subs = []
    for sub_id, sub in all_subs.items():
        if sub.get("test_id") == test_id:
            if question_id is None or sub.get("question_id") == question_id:
                if sub.get("code"):  # Only consider submissions with code
                    test_subs.append({
                        "submission_id": sub_id,
                        "student_id": sub.get("student_id"),
                        "question_id": sub.get("question_id"),
                        "code": sub.get("code"),
                        "language": sub.get("language", "python"),
                        "score": sub.get("score", 0),
                        "submitted_at": sub.get("submitted_at")
                    })
    
    # Compare all pairs
    suspicious_pairs = []
    for i in range(len(test_subs)):
        for j in range(i + 1, len(test_subs)):
            sub1 = test_subs[i]
            sub2 = test_subs[j]
            
            # Only compare same question
            if sub1["question_id"] != sub2["question_id"]:
                continue
            
            # Only compare same language (cross-language plagiarism is harder to detect)
            if sub1["language"] != sub2["language"]:
                continue
            
            similarity = calculate_similarity(sub1["code"], sub2["code"], sub1["language"])
            
            if similarity["overall_similarity"] >= threshold:
                suspicious_pairs.append({
                    "submission_1": {
                        "submission_id": sub1["submission_id"],
                        "student_id": sub1["student_id"],
                        "question_id": sub1["question_id"],
                        "score": sub1["score"],
                        "submitted_at": sub1["submitted_at"]
                    },
                    "submission_2": {
                        "submission_id": sub2["submission_id"],
                        "student_id": sub2["student_id"],
                        "question_id": sub2["question_id"],
                        "score": sub2["score"],
                        "submitted_at": sub2["submitted_at"]
                    },
                    "similarity": similarity,
                    "language": sub1["language"]
                })
    
    # Sort by overall similarity descending
    suspicious_pairs.sort(key=lambda x: x["similarity"]["overall_similarity"], reverse=True)
    
    return suspicious_pairs


def get_student_submission_codes(test_id: str, student_id: str) -> Dict[str, str]:
    """
    Get all code submissions for a student in a test, keyed by question_id.
    """
    from firebase_admin import db
    
    all_subs = db.reference("/submissions").get() or {}
    
    student_codes = {}
    for sub_id, sub in all_subs.items():
        if sub.get("test_id") == test_id and sub.get("student_id") == student_id:
            qid = sub.get("question_id")
            if qid and sub.get("code"):
                # Keep the latest submission per question
                if qid not in student_codes or sub.get("submitted_at", "") > student_codes[qid].get("submitted_at", ""):
                    student_codes[qid] = {
                        "code": sub.get("code"),
                        "language": sub.get("language", "python"),
                        "submitted_at": sub.get("submitted_at"),
                        "score": sub.get("score", 0)
                    }
    
    return student_codes


def cross_question_plagiarism_check(test_id: str, threshold: float = 0.6) -> List[Dict]:
    """
    Check for plagiarism across different questions (students copying from each other across questions).
    """
    from firebase_admin import db
    
    all_subs = db.reference("/submissions").get() or {}
    
    # Group by student
    student_subs = {}
    for sub_id, sub in all_subs.items():
        if sub.get("test_id") == test_id and sub.get("code"):
            sid = sub.get("student_id")
            if sid not in student_subs:
                student_subs[sid] = []
            student_subs[sid].append({
                "submission_id": sub_id,
                "question_id": sub.get("question_id"),
                "code": sub.get("code"),
                "language": sub.get("language", "python"),
                "score": sub.get("score", 0)
            })
    
    # Compare each student's submissions against other students' submissions for different questions
    suspicious = []
    students = list(student_subs.keys())
    
    for i in range(len(students)):
        for j in range(i + 1, len(students)):
            student1 = students[i]
            student2 = students[j]
            
            for sub1 in student_subs[student1]:
                for sub2 in student_subs[student2]:
                    # Different questions
                    if sub1["question_id"] == sub2["question_id"]:
                        continue
                    
                    if sub1["language"] != sub2["language"]:
                        continue
                    
                    similarity = calculate_similarity(sub1["code"], sub2["code"], sub1["language"])
                    
                    if similarity["overall_similarity"] >= threshold:
                        suspicious.append({
                            "student_1": student1,
                            "student_2": student2,
                            "submission_1": sub1,
                            "submission_2": sub2,
                            "similarity": similarity
                        })
    
    return suspicious
