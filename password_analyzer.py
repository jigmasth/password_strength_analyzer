import re
import math
import string
from collections import Counter

class PasswordStrengthAnalyzer:
    """
    A comprehensive password strength analyzer that evaluates passwords based on:
    - Entropy calculation
    - Complexity checks (length, character diversity)
    - Common pattern detection
    - Dictionary attack simulation
    """
    
    def __init__(self):
        # Character set sizes for entropy calculation
        self.char_set_sizes = {
            'lowercase': 26,
            'uppercase': 26,
            'digits': 10,
            'special': 32  # Common special characters
        }
        
        # Common weak patterns
        self.common_passwords = {
            'password', '123456', '12345678', 'qwerty', 'abc123', 
            'monkey', 'letmein', 'dragon', 'baseball', 'iloveyou',
            'trustno1', 'sunshine', 'master', 'welcome', 'shadow'
        }
        
        self.common_keyboard_patterns = [
            'qwerty', 'asdfgh', 'zxcvbn', '123456', 'qwertyuiop',
            'asdfghjkl', 'zxcvbnm', '1qaz2wsx', 'qwerty123'
        ]
        
    def calculate_entropy(self, password):
        """
        Calculate password entropy in bits.
        Entropy = log2(possible_characters^length) = length * log2(possible_characters)
        """
        if not password:
            return 0.0
        
        char_set_size = 0
        
        # Determine which character sets are used
        if any(c.islower() for c in password):
            char_set_size += self.char_set_sizes['lowercase']
        if any(c.isupper() for c in password):
            char_set_size += self.char_set_sizes['uppercase']
        if any(c.isdigit() for c in password):
            char_set_size += self.char_set_sizes['digits']
        if any(c in string.punctuation for c in password):
            char_set_size += self.char_set_sizes['special']
        
        # If only one type, use that specific size
        if char_set_size == 0:
            return 0.0
        
        # Calculate entropy: length * log2(char_set_size)
        entropy = len(password) * math.log2(char_set_size)
        return round(entropy, 2)
    
    def calculate_effective_entropy(self, password):
        """
        Calculate effective entropy considering common patterns and repetitions
        """
        base_entropy = self.calculate_entropy(password)
        
        # Penalize for repeated characters
        repeats = len(password) - len(set(password))
        repeat_penalty = repeats * 0.5
        
        # Penalize for sequential characters
        sequential_penalty = 0
        for i in range(len(password) - 2):
            if (ord(password[i+1]) - ord(password[i]) == 1 and 
                ord(password[i+2]) - ord(password[i+1]) == 1):
                sequential_penalty += 2
        
        # Check for common words/patterns
        pattern_penalty = 0
        lower_pass = password.lower()
        for pattern in self.common_keyboard_patterns:
            if pattern in lower_pass:
                pattern_penalty += len(pattern) * 1.5
        
        effective = base_entropy - repeat_penalty - sequential_penalty - pattern_penalty
        return max(0, round(effective, 2))
    
    def complexity_checks(self, password):
        """
        Perform detailed complexity checks
        """
        checks = {
            'length': len(password),
            'has_lowercase': bool(re.search(r'[a-z]', password)),
            'has_uppercase': bool(re.search(r'[A-Z]', password)),
            'has_digits': bool(re.search(r'\d', password)),
            'has_special': bool(re.search(r'[!@#$%^&*(),.?":{}|<>]', password)),
            'no_whitespace': ' ' not in password,
        }
        
        # Additional checks
        checks['character_repetition'] = self._check_repetition(password)
        checks['sequential_chars'] = self._check_sequential(password)
        checks['keyboard_pattern'] = self._check_keyboard_pattern(password)
        checks['common_password'] = password.lower() in self.common_passwords
        
        # Calculate variety score
        variety_count = sum([
            checks['has_lowercase'], checks['has_uppercase'],
            checks['has_digits'], checks['has_special']
        ])
        checks['character_variety'] = variety_count
        
        return checks
    
    def _check_repetition(self, password):
        """
        Check for repeated characters or patterns
        """
        # Check for repeated characters (3+ times)
        for char in set(password):
            if password.count(char) >= 3:
                return True
        
        # Check for repeated substrings (like "abcabc")
        for length in range(2, len(password) // 2 + 1):
            substring = password[:length]
            if password.count(substring) >= 2:
                return True
        
        return False
    
    def _check_sequential(self, password):
        """
        Check for sequential characters (abc, 123, etc.)
        """
        lower_pass = password.lower()
        
        # Check forward sequences
        for i in range(len(lower_pass) - 2):
            if (ord(lower_pass[i+1]) - ord(lower_pass[i]) == 1 and
                ord(lower_pass[i+2]) - ord(lower_pass[i+1]) == 1):
                return True
        
        # Check backward sequences (cba, 321, etc.)
        for i in range(len(lower_pass) - 2):
            if (ord(lower_pass[i]) - ord(lower_pass[i+1]) == 1 and
                ord(lower_pass[i+1]) - ord(lower_pass[i+2]) == 1):
                return True
        
        return False
    
    def _check_keyboard_pattern(self, password):
        """
        Check for common keyboard patterns
        """
        lower_pass = password.lower()
        for pattern in self.common_keyboard_patterns:
            if pattern in lower_pass:
                return True
        return False
    
    def get_strength_score(self, password):
        """
        Calculate overall strength score (0-100)
        """
        if not password:
            return 0
        
        score = 0
        
        # Length scoring (up to 30 points)
        length = len(password)
        if length >= 12:
            score += 30
        elif length >= 10:
            score += 25
        elif length >= 8:
            score += 15
        elif length >= 6:
            score += 5
        
        # Character variety scoring (up to 25 points)
        variety = 0
        if re.search(r'[a-z]', password):
            variety += 6.25
        if re.search(r'[A-Z]', password):
            variety += 6.25
        if re.search(r'\d', password):
            variety += 6.25
        if re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
            variety += 6.25
        score += min(25, variety)
        
        # Entropy scoring (up to 30 points)
        entropy = self.calculate_entropy(password)
        if entropy >= 80:
            score += 30
        elif entropy >= 60:
            score += 22
        elif entropy >= 40:
            score += 15
        elif entropy >= 20:
            score += 8
        
        # Penalties (up to -15 points)
        # Penalize for common patterns
        if self._check_repetition(password):
            score -= 5
        if self._check_sequential(password):
            score -= 5
        if self._check_keyboard_pattern(password):
            score -= 5
        if password.lower() in self.common_passwords:
            score -= 10
        
        return max(0, min(100, score))
    
    def get_strength_label(self, score):
        """
        Convert score to strength label
        """
        if score >= 80:
            return "VERY STRONG"
        elif score >= 60:
            return "STRONG"
        elif score >= 40:
            return "MODERATE"
        elif score >= 20:
            return "WEAK"
        else:
            return "VERY WEAK"
    
    def get_crack_time_estimate(self, password):
        """
        Estimate time to crack the password (very approximate)
        """
        entropy = self.calculate_effective_entropy(password)
        
        # Assume 1 billion guesses per second (modern GPU)
        guesses_per_second = 1_000_000_000
        total_guesses = 2 ** entropy
        
        if total_guesses <= 0:
            return "Instantly"
        
        seconds = total_guesses / guesses_per_second
        
        if seconds < 60:
            return "Less than a minute"
        elif seconds < 3600:
            return f"{seconds/60:.1f} minutes"
        elif seconds < 86400:
            return f"{seconds/3600:.1f} hours"
        elif seconds < 31536000:
            return f"{seconds/86400:.1f} days"
        elif seconds < 31536000 * 100:
            return f"{seconds/31536000:.1f} years"
        else:
            return "Centuries"
    
    def analyze(self, password):
        """
        Perform complete password analysis
        """
        if not password or not isinstance(password, str):
            return {"error": "Invalid password input"}
        
        checks = self.complexity_checks(password)
        score = self.get_strength_score(password)
        
        # Generate suggestions for improvement
        suggestions = []
        if checks['length'] < 10:
            suggestions.append("Use at least 10-12 characters")
        if not checks['has_uppercase']:
            suggestions.append("Add uppercase letters")
        if not checks['has_digits']:
            suggestions.append("Add numbers")
        if not checks['has_special']:
            suggestions.append("Add special characters (!@#$% etc.)")
        if checks['character_repetition']:
            suggestions.append("Avoid repeating characters")
        if checks['sequential_chars']:
            suggestions.append("Avoid sequential characters (abc, 123)")
        if checks['keyboard_pattern']:
            suggestions.append("Avoid keyboard patterns (qwerty, asdf)")
        if checks['common_password']:
            suggestions.append("Avoid common passwords")
        
        analysis = {
            "password": "*" * len(password),  # Mask the actual password
            "length": len(password),
            "entropy_bits": self.calculate_entropy(password),
            "effective_entropy_bits": self.calculate_effective_entropy(password),
            "strength_score": score,
            "strength_label": self.get_strength_label(score),
            "crack_time_estimate": self.get_crack_time_estimate(password),
            "complexity_checks": checks,
            "suggestions": suggestions,
            "is_strong": score >= 60
        }
        
        return analysis


def main():
    """
    Interactive password strength analyzer with examples
    """
    analyzer = PasswordStrengthAnalyzer()
    
    print("=" * 60)
    print("PASSWORD STRENGTH ANALYZER")
    print("=" * 60)
    print("\nThis tool evaluates password security using:")
    print("- Entropy calculation (bits)")
    print("- Complexity checks (character types, patterns)")
    print("- Common pattern detection")
    print("- Crack time estimation\n")
    
    # Demonstration with example passwords
    print("--- DEMONSTRATION ---")
    example_passwords = [
        "password",
        "123456",
        "Qwerty123",
        "MySecureP@ssw0rd2024!",
        "aB3$",
        "correcthorsebatterystaple"
    ]
    
    for pwd in example_passwords:
        print(f"\nAnalyzing: {pwd}")
        print("-" * 40)
        result = analyzer.analyze(pwd)
        print(f"Strength: {result['strength_label']} (Score: {result['strength_score']}/100)")
        print(f"Entropy: {result['entropy_bits']} bits (Effective: {result['effective_entropy_bits']} bits)")
        print(f"Estimated crack time: {result['crack_time_estimate']}")
        if result['suggestions']:
            print("Suggestions:")
            for suggestion in result['suggestions'][:3]:  # Show top 3 suggestions
                print(f"  - {suggestion}")
    
    # Interactive mode
    print("\n" + "=" * 60)
    print("INTERACTIVE MODE")
    print("=" * 60)
    
    while True:
        print("\nEnter a password to analyze (or 'quit' to exit):")
        password = input("> ").strip()
        
        if password.lower() == 'quit':
            print("Goodbye! Stay secure!")
            break
        
        if not password:
            print("Please enter a valid password.")
            continue
        
        result = analyzer.analyze(password)
        
        print("\n" + "=" * 40)
        print(f"Password: {result['password']}")
        print(f"Length: {result['length']} characters")
        print(f"Strength: {result['strength_label']}")
        print(f"Score: {result['strength_score']}/100")
        print(f"Entropy: {result['entropy_bits']} bits")
        print(f"Effective Entropy: {result['effective_entropy_bits']} bits")
        print(f"Estimated crack time: {result['crack_time_estimate']}")
        
        print("\nComplexity Details:")
        checks = result['complexity_checks']
        print(f"  - Has lowercase: {checks['has_lowercase']}")
        print(f"  - Has uppercase: {checks['has_uppercase']}")
        print(f"  - Has digits: {checks['has_digits']}")
        print(f"  - Has special chars: {checks['has_special']}")
        print(f"  - Character variety: {checks['character_variety']}/4")
        print(f"  - Contains repetitions: {checks['character_repetition']}")
        print(f"  - Contains sequences: {checks['sequential_chars']}")
        print(f"  - Keyboard pattern: {checks['keyboard_pattern']}")
        print(f"  - Common password: {checks['common_password']}")
        
        if result['suggestions']:
            print("\nImprovement Suggestions:")
            for suggestion in result['suggestions']:
                print(f"  ? {suggestion}")
        
        print("=" * 40)


if __name__ == "__main__":
    main()
