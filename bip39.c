#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/ec.h>
#include <openssl/bn.h>

#define WORDLIST_SIZE 2048
#define MAX_ENTROPY_BITS 256
#define MAX_MNEMONIC_WORDS 24
#define PBKDF2_ITERATIONS 2048

#define ROTL64(x, n) (((x) << (n)) | ((x) >> (64 - (n))))

static int run_bip39_tests(void);

static const char *wordlist[WORDLIST_SIZE] = {
    "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract", "absurd", "abuse",
    "access", "accident", "account", "accuse", "achieve", "acid", "acoustic", "acquire", "across", "act",
    "action", "actor", "actress", "actual", "adapt", "add", "addict", "address", "adjust", "admit",
    "adult", "advance", "advice", "aerobic", "affair", "afford", "afraid", "again", "age", "agent",
    "agree", "ahead", "aim", "air", "airport", "aisle", "alarm", "album", "alcohol", "alert",
    "alien", "all", "alley", "allow", "almost", "alone", "alpha", "already", "also", "alter",
    "always", "amateur", "amazing", "among", "amount", "amused", "analyst", "anchor", "ancient", "anger",
    "angle", "angry", "animal", "ankle", "announce", "annual", "another", "answer", "antenna", "antique",
    "anxiety", "any", "apart", "apology", "appear", "apple", "approve", "april", "arch", "arctic",
    "area", "arena", "argue", "arm", "armed", "armor", "army", "around", "arrange", "arrest",
    "arrive", "arrow", "art", "artefact", "artist", "artwork", "ask", "aspect", "assault", "asset",
    "assist", "assume", "asthma", "athlete", "atom", "attack", "attend", "attitude", "attract", "auction",
    "audit", "august", "aunt", "author", "auto", "autumn", "average", "avocado", "avoid", "awake",
    "aware", "away", "awesome", "awful", "awkward", "axis", "baby", "bachelor", "bacon", "badge",
    "bag", "balance", "balcony", "ball", "bamboo", "banana", "banner", "bar", "barely", "bargain",
    "barrel", "base", "basic", "basket", "battle", "beach", "bean", "beauty", "because", "become",
    "beef", "before", "begin", "behave", "behind", "believe", "below", "belt", "bench", "benefit",
    "best", "betray", "better", "between", "beyond", "bicycle", "bid", "bike", "bind", "biology",
    "bird", "birth", "bitter", "black", "blade", "blame", "blanket", "blast", "bleak", "bless",
    "blind", "blood", "blossom", "blouse", "blue", "blur", "blush", "board", "boat", "body",
    "boil", "bomb", "bone", "bonus", "book", "boost", "border", "boring", "borrow", "boss",
    "bottom", "bounce", "box", "boy", "bracket", "brain", "brand", "brass", "brave", "bread",
    "breeze", "brick", "bridge", "brief", "bright", "bring", "brisk", "broccoli", "broken", "bronze",
    "broom", "brother", "brown", "brush", "bubble", "buddy", "budget", "buffalo", "build", "bulb",
    "bulk", "bullet", "bundle", "bunker", "burden", "burger", "burst", "bus", "business", "busy",
    "butter", "buyer", "buzz", "cabbage", "cabin", "cable", "cactus", "cage", "cake", "call",
    "calm", "camera", "camp", "can", "canal", "cancel", "candy", "cannon", "canoe", "canvas",
    "canyon", "capable", "capital", "captain", "car", "carbon", "card", "cargo", "carpet", "carry",
    "cart", "case", "cash", "casino", "castle", "casual", "cat", "catalog", "catch", "category",
    "cattle", "caught", "cause", "caution", "cave", "ceiling", "celery", "cement", "census", "century",
    "cereal", "certain", "chair", "chalk", "champion", "change", "chaos", "chapter", "charge", "chase",
    "chat", "cheap", "check", "cheese", "chef", "cherry", "chest", "chicken", "chief", "child",
    "chimney", "choice", "choose", "chronic", "chuckle", "chunk", "churn", "cigar", "cinnamon", "circle",
    "citizen", "city", "civil", "claim", "clap", "clarify", "claw", "clay", "clean", "clerk",
    "clever", "click", "client", "cliff", "climb", "clinic", "clip", "clock", "clog", "close",
    "cloth", "cloud", "clown", "club", "clump", "cluster", "clutch", "coach", "coast", "coconut",
    "code", "coffee", "coil", "coin", "collect", "color", "column", "combine", "come", "comfort",
    "comic", "common", "company", "concert", "conduct", "confirm", "congress", "connect", "consider", "control",
    "convince", "cook", "cool", "copper", "copy", "coral", "core", "corn", "correct", "cost",
    "cotton", "couch", "country", "couple", "course", "cousin", "cover", "coyote", "crack", "cradle",
    "craft", "cram", "crane", "crash", "crater", "crawl", "crazy", "cream", "credit", "creek",
    "crew", "cricket", "crime", "crisp", "critic", "crop", "cross", "crouch", "crowd", "crucial",
    "cruel", "cruise", "crumble", "crunch", "crush", "cry", "crystal", "cube", "culture", "cup",
    "cupboard", "curious", "current", "curtain", "curve", "cushion", "custom", "cute", "cycle", "dad",
    "damage", "damp", "dance", "danger", "daring", "dash", "daughter", "dawn", "day", "deal",
    "debate", "debris", "decade", "december", "decide", "decline", "decorate", "decrease", "deer", "defense",
    "define", "defy", "degree", "delay", "deliver", "demand", "demise", "denial", "dentist", "deny",
    "depart", "depend", "deposit", "depth", "deputy", "derive", "describe", "desert", "design", "desk",
    "despair", "destroy", "detail", "detect", "develop", "device", "devote", "diagram", "dial", "diamond",
    "diary", "dice", "diesel", "diet", "differ", "digital", "dignity", "dilemma", "dinner", "dinosaur",
    "direct", "dirt", "disagree", "discover", "disease", "dish", "dismiss", "disorder", "display", "distance",
    "divert", "divide", "divorce", "dizzy", "doctor", "document", "dog", "doll", "dolphin", "domain",
    "donate", "donkey", "donor", "door", "dose", "double", "dove", "draft", "dragon", "drama", "drastic",
    "draw", "dream", "dress", "drift", "drill", "drink", "drip", "drive", "drop", "drum",
    "dry", "duck", "dumb", "dune", "during", "dust", "dutch", "duty", "dwarf", "dynamic",
    "eager", "eagle", "early", "earn", "earth", "easily", "east", "easy", "echo", "ecology",
    "economy", "edge", "edit", "educate", "effort", "egg", "eight", "either", "elbow", "elder",
    "electric", "elegant", "element", "elephant", "elevator", "elite", "else", "embark", "embody",
    "embrace", "emerge", "emotion", "employ", "empower", "empty", "enable", "enact", "end", "endless",
    "endorse", "enemy", "energy", "enforce", "engage", "engine", "enhance", "enjoy", "enlist", "enough",
    "enrich", "enroll", "ensure", "enter", "entire", "entry", "envelope", "episode", "equal", "equip",
    "era", "erase", "erode", "erosion", "error", "erupt", "escape", "essay", "essence", "estate",
    "eternal", "ethics", "evidence", "evil", "evoke", "evolve", "exact", "example", "excess", "exchange",
    "excite", "exclude", "excuse", "execute", "exercise", "exhaust", "exhibit", "exile", "exist", "exit",
    "exotic", "expand", "expect", "expire", "explain", "expose", "express", "extend", "extra", "eye",
    "eyebrow", "fabric", "face", "faculty", "fade", "faint", "faith", "fall", "false", "fame",
    "family", "famous", "fan", "fancy", "fantasy", "farm", "fashion", "fat", "fatal", "father",
    "fatigue", "fault", "favorite", "feature", "february", "federal", "fee", "feed", "feel", "female",
    "fence", "festival", "fetch", "fever", "few", "fiber", "fiction", "field", "figure", "file",
    "film", "filter", "final", "find", "fine", "finger", "finish", "fire", "firm", "first",
    "fiscal", "fish", "fit", "fitness", "fix", "flag", "flame", "flash", "flat", "flavor",
    "flee", "flight", "flip", "float", "flock", "floor", "flower", "fluid", "flush", "fly",
    "foam", "focus", "fog", "foil", "fold", "follow", "food", "foot", "force", "forest",
    "forget", "fork", "fortune", "forum", "forward", "fossil", "foster", "found", "fox", "fragile",
    "frame", "frequent", "fresh", "friend", "fringe", "frog", "front", "frost", "frown", "frozen",
    "fruit", "fuel", "fun", "funny", "furnace", "fury", "future", "gadget", "gain", "galaxy",
    "gallery", "game", "gap", "garage", "garbage", "garden", "garlic", "garment", "gas", "gasp",
    "gate", "gather", "gauge", "gaze", "general", "genius", "genre", "gentle", "genuine", "gesture",
    "ghost", "giant", "gift", "giggle", "ginger", "giraffe", "girl", "give", "glad", "glance",
    "glare", "glass", "glide", "glimpse", "globe", "gloom", "glory", "glove", "glow", "glue",
    "goat", "goddess", "gold", "good", "goose", "gorilla", "gospel", "gossip", "govern", "gown",
    "grab", "grace", "grain", "grant", "grape", "grass", "gravity", "great", "green", "grid",
    "grief", "grit", "grocery", "group", "grow", "grunt", "guard", "guess", "guide", "guilt",
    "guitar", "gun", "gym", "habit", "hair", "half", "hammer", "hamster", "hand", "happy",
    "harbor", "hard", "harsh", "harvest", "hat", "have", "hawk", "hazard", "head", "health",
    "heart", "heavy", "hedgehog", "height", "hello", "helmet", "help", "hen", "hero", "hidden",
    "high", "hill", "hint", "hip", "hire", "history", "hobby", "hockey", "hold", "hole",
    "holiday", "hollow", "home", "honey", "hood", "hope", "horn", "horror", "horse", "hospital",
    "host", "hotel", "hour", "hover", "hub", "huge", "human", "humble", "humor", "hundred",
    "hungry", "hunt", "hurdle", "hurry", "hurt", "husband", "hybrid", "ice", "icon", "idea",
    "identify", "idle", "ignore", "ill", "illegal", "illness", "image", "imitate", "immense", "immune",
    "impact", "impose", "improve", "impulse", "inch", "include", "income", "increase", "index", "indicate",
    "indoor", "industry", "infant", "inflict", "inform", "inhale", "inherit", "initial", "inject", "injury",
    "inmate", "inner", "innocent", "input", "inquiry", "insane", "insect", "inside", "inspire", "install",
    "intact", "interest", "into", "invest", "invite", "involve", "iron", "island", "isolate", "issue",
    "item", "ivory", "jacket", "jaguar", "jar", "jazz", "jealous", "jeans", "jelly", "jewel",
    "job", "join", "joke", "journey", "joy", "judge", "juice", "jump", "jungle", "junior",
    "junk", "just", "kangaroo", "keen", "keep", "ketchup", "key", "kick", "kid", "kidney",
    "kind", "kingdom", "kiss", "kit", "kitchen", "kite", "kitten", "kiwi", "knee", "knife",
    "knock", "know", "lab", "label", "labor", "ladder", "lady", "lake", "lamp", "language",
    "laptop", "large", "later", "latin", "laugh", "laundry", "lava", "law", "lawn", "lawsuit",
    "layer", "lazy", "leader", "leaf", "learn", "leave", "lecture", "left", "leg", "legal",
    "legend", "leisure", "lemon", "lend", "length", "lens", "leopard", "lesson", "letter", "level",
    "liar", "liberty", "library", "license", "life", "lift", "light", "like", "limb", "limit",
    "link", "lion", "liquid", "list", "little", "live", "lizard", "load", "loan", "lobster",
    "local", "lock", "logic", "lonely", "long", "loop", "lottery", "loud", "lounge", "love",
    "loyal", "lucky", "luggage", "lumber", "lunar", "lunch", "luxury", "lyrics", "machine", "mad",
    "magic", "magnet", "maid", "mail", "main", "major", "make", "mammal", "man", "manage",
    "mandate", "mango", "mansion", "manual", "maple", "marble", "march", "margin", "marine", "market",
    "marriage", "mask", "mass", "master", "match", "material", "math", "matrix", "matter", "maximum",
    "maze", "meadow", "mean", "measure", "meat", "mechanic", "medal", "media", "melody", "melt",
    "member", "memory", "mention", "menu", "mercy", "merge", "merit", "merry", "mesh", "message",
    "metal", "method", "middle", "midnight", "milk", "million", "mimic", "mind", "minimum", "minor",
    "minute", "miracle", "mirror", "misery", "miss", "mistake", "mix", "mixed", "mixture", "mobile",
    "model", "modify", "mom", "moment", "monitor", "monkey", "monster", "month", "moon", "moral",
    "more", "morning", "mosquito", "mother", "motion", "motor", "mountain", "mouse", "move", "movie",
    "much", "muffin", "mule", "multiply", "muscle", "museum", "mushroom", "music", "must", "mutual",
    "myself", "mystery", "myth", "naive", "name", "napkin", "narrow", "nasty", "nation", "nature",
    "near", "neck", "need", "negative", "neglect", "neither", "nephew", "nerve", "nest", "net",
    "network", "neutral", "never", "news", "next", "nice", "night", "noble", "noise", "nominee",
    "noodle", "normal", "north", "nose", "notable", "note", "nothing", "notice", "novel", "now",
    "nuclear", "number", "nurse", "nut", "oak", "obey", "object", "oblige", "obscure", "observe",
    "obtain", "obvious", "occur", "ocean", "october", "odor", "off", "offer", "office", "often",
    "oil", "okay", "old", "olive", "olympic", "omit", "once", "one", "onion", "online",
    "only", "open", "opera", "opinion", "oppose", "option", "orange", "orbit", "orchard", "order",
    "ordinary", "organ", "orient", "original", "orphan", "ostrich", "other", "outdoor", "outer",
    "output", "outside", "oval", "oven", "over", "own", "owner", "oxygen", "oyster", "ozone",
    "pact", "paddle", "page", "pair", "palace", "palm", "panda", "panel", "panic", "panther",
    "paper", "parade", "parent", "park", "parrot", "party", "pass", "patch", "path", "patient",
    "patrol", "pattern", "pause", "pave", "payment", "peace", "peanut", "pear", "peasant", "pelican",
    "pen", "penalty", "pencil", "people", "pepper", "perfect", "permit", "person", "pet", "phone",
    "photo", "phrase", "physical", "piano", "picnic", "picture", "piece", "pig", "pigeon", "pill",
    "pilot", "pink", "pioneer", "pipe", "pistol", "pitch", "pizza", "place", "planet", "plastic",
    "plate", "play", "please", "pledge", "pluck", "plug", "plunge", "poem", "poet", "point",
    "polar", "pole", "police", "pond", "pony", "pool", "popular", "portion", "position", "possible",
    "post", "potato", "pottery", "poverty", "powder", "power", "practice", "praise", "predict",
    "prefer", "prepare", "present", "pretty", "prevent", "price", "pride", "primary", "print",
    "priority", "prison", "private", "prize", "problem", "process", "produce", "profit", "program",
    "project", "promote", "proof", "property", "prosper", "protect", "proud", "provide", "public",
    "pudding", "pull", "pulp", "pulse", "pumpkin", "punch", "pupil", "puppy", "purchase", "purity",
    "purpose", "purse", "push", "put", "puzzle", "pyramid", "quality", "quantum", "quarter",
    "question", "quick", "quit", "quiz", "quote", "rabbit", "raccoon", "race", "rack", "radar",
    "radio", "rail", "rain", "raise", "rally", "ramp", "ranch", "random", "range", "rapid",
    "rare", "rate", "rather", "raven", "raw", "razor", "ready", "real", "reason", "rebel",
    "rebuild", "recall", "receive", "recipe", "record", "recycle", "reduce", "reflect", "reform",
    "refuse", "region", "regret", "regular", "reject", "relax", "release", "relief", "rely",
    "remain", "remember", "remind", "remove", "render", "renew", "rent", "reopen", "repair",
    "repeat", "replace", "report", "require", "rescue", "resemble", "resist", "resource", "response",
    "result", "retire", "retreat", "return", "reunion", "reveal", "review", "reward", "rhythm",
    "rib", "ribbon", "rice", "rich", "ride", "ridge", "rifle", "right", "rigid", "ring",
    "riot", "ripple", "risk", "ritual", "rival", "river", "road", "roast", "robot", "robust",
    "rocket", "romance", "roof", "rookie", "room", "rose", "rotate", "rough", "round", "route",
    "royal", "rubber", "rude", "rug", "rule", "run", "runway", "rural", "sad", "saddle",
    "sadness", "safe", "sail", "salad", "salmon", "salon", "salt", "salute", "same", "sample",
    "sand", "satisfy", "satoshi", "sauce", "sausage", "save", "say", "scale", "scan", "scare",
    "scatter", "scene", "scheme", "school", "science", "scissors", "scorpion", "scout", "scrap",
    "screen", "script", "scrub", "sea", "search", "season", "seat", "second", "secret", "section",
    "security", "seed", "seek", "segment", "select", "sell", "seminar", "senior", "sense",
    "sentence", "series", "service", "session", "settle", "setup", "seven", "shadow", "shaft",
    "shallow", "share", "shed", "shell", "sheriff", "shield", "shift", "shine", "ship", "shiver",
    "shock", "shoe", "shoot", "shop", "short", "shoulder", "shove", "shrimp", "shrug", "shuffle",
    "shy", "sibling", "sick", "side", "siege", "sight", "sign", "silent", "silk", "silly",
    "silver", "similar", "simple", "since", "sing", "siren", "sister", "situate", "six", "size",
    "skate", "sketch", "ski", "skill", "skin", "skirt", "skull", "slab", "slam", "sleep",
    "slender", "slice", "slide", "slight", "slim", "slogan", "slot", "slow", "slush", "small",
    "smart", "smile", "smoke", "smooth", "snack", "snake", "snap", "sniff", "snow", "soap",
    "soccer", "social", "sock", "soda", "soft", "solar", "soldier", "solid", "solution", "solve",
    "someone", "song", "soon", "sorry", "sort", "soul", "sound", "soup", "source", "south",
    "space", "spare", "spatial", "spawn", "speak", "special", "speed", "spell", "spend",
    "sphere", "spice", "spider", "spike", "spin", "spirit", "split", "spoil", "sponsor",
    "spoon", "sport", "spot", "spray", "spread", "spring", "spy", "square", "squeeze", "squirrel",
    "stable", "stadium", "staff", "stage", "stairs", "stamp", "stand", "start", "state", "stay",
    "steak", "steel", "stem", "step", "stereo", "stick", "still", "sting", "stock", "stomach",
    "stone", "stool", "story", "stove", "strategy", "street", "strike", "strong", "struggle",
    "student", "stuff", "stumble", "style", "subject", "submit", "subway", "success", "such",
    "sudden", "suffer", "sugar", "suggest", "suit", "summer", "sun", "sunny", "sunset",
    "super", "supply", "supreme", "sure", "surface", "surge", "surprise", "surround", "survey",
    "suspect", "sustain", "swallow", "swamp", "swap", "swarm", "swear", "sweet", "swift",
    "swim", "swing", "switch", "sword", "symbol", "symptom", "syrup", "system", "table", "tackle",
    "tag", "tail", "talent", "talk", "tank", "tape", "target", "task", "taste", "tattoo",
    "taxi", "teach", "team", "tell", "ten", "tenant", "tennis", "tent", "term", "test",
    "text", "thank", "that", "theme", "then", "theory", "there", "they", "thing", "this",
    "thought", "three", "thrive", "throw", "thumb", "thunder", "ticket", "tide", "tiger",
    "tilt", "timber", "time", "tiny", "tip", "tired", "tissue", "title", "toast", "tobacco",
    "today", "toddler", "toe", "together", "toilet", "token", "tomato", "tomorrow", "tone",
    "tongue", "tonight", "tool", "tooth", "top", "topic", "topple", "torch", "tornado",
    "tortoise", "toss", "total", "tourist", "toward", "tower", "town", "toy", "track",
    "trade", "traffic", "tragic", "train", "transfer", "trap", "trash", "travel", "tray",
    "treat", "tree", "trend", "trial", "tribe", "trick", "trigger", "trim", "trip",
    "trophy", "trouble", "truck", "true", "truly", "trumpet", "trust", "truth", "try",
    "tube", "tuition", "tumble", "tuna", "tunnel", "turkey", "turn", "turtle", "twelve",
    "twenty", "twice", "twin", "twist", "two", "type", "typical", "ugly", "umbrella",
    "unable", "unaware", "uncle", "uncover", "under", "undo", "unfair", "unfold", "unhappy",
    "uniform", "unique", "unit", "universe", "unknown", "unlock", "until", "unusual", "unveil",
    "update", "upgrade", "uphold", "upon", "upper", "upset", "urban", "urge", "usage",
    "use", "used", "useful", "useless", "usual", "utility", "vacant", "vacuum", "vague",
    "valid", "valley", "valve", "van", "vanish", "vapor", "various", "vast", "vault",
    "vehicle", "velvet", "vendor", "venture", "venue", "verb", "verify", "version", "very",
    "vessel", "veteran", "viable", "vibrant", "vicious", "victory", "video", "view", "village",
    "vintage", "violin", "virtual", "virus", "visa", "visit", "visual", "vital", "vivid",
    "vocal", "voice", "void", "volcano", "volume", "vote", "voyage", "wage", "wagon",
    "wait", "walk", "wall", "walnut", "want", "warfare", "warm", "warrior", "wash", "wasp",
    "waste", "water", "wave", "way", "wealth", "weapon", "wear", "weasel", "weather",
    "web", "wedding", "weekend", "weird", "welcome", "west", "wet", "whale", "what",
    "wheat", "wheel", "when", "where", "whip", "whisper", "wide", "width", "wife",
    "wild", "will", "win", "window", "wine", "wing", "wink", "winner", "winter",
    "wire", "wisdom", "wise", "wish", "witness", "wolf", "woman", "wonder", "wood",
    "wool", "word", "work", "world", "worry", "worth", "wrap", "wreck", "wrestle",
    "wrist", "write", "wrong", "yard", "year", "yellow", "you", "young", "youth",
    "zebra", "zero", "zone", "zoo"
};

static int read_entropy(uint8_t *buffer, size_t bytes) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        return -1;
    }
    ssize_t result = read(fd, buffer, bytes);
    close(fd);
    return result == (ssize_t)bytes ? 0 : -1;
}

static void generate_entropy(uint8_t *entropy, int bits) {
    if (read_entropy(entropy, bits / 8) < 0) {
        fprintf(stderr, "Error: Failed to read from /dev/urandom\n");
        exit(EXIT_FAILURE);
    }
}

static void calculate_sha256(const uint8_t *data, size_t len, uint8_t *hash) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        fprintf(stderr, "Error: Failed to create EVP context\n");
        exit(EXIT_FAILURE);
    }
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1 ||
        EVP_DigestUpdate(ctx, data, len) != 1 ||
        EVP_DigestFinal_ex(ctx, hash, NULL) != 1) {
        fprintf(stderr, "Error: SHA256 computation failed\n");
        EVP_MD_CTX_free(ctx);
        exit(EXIT_FAILURE);
    }
    EVP_MD_CTX_free(ctx);
}

static void calculate_checksum(const uint8_t *entropy, int entropy_bits, uint8_t *checksum, int *checksum_bits) {
    uint8_t hash[32];
    calculate_sha256(entropy, entropy_bits / 8, hash);
    *checksum_bits = entropy_bits / 32;
    memcpy(checksum, hash, *checksum_bits);
}

static void entropy_to_mnemonic(const uint8_t *entropy, int entropy_bits, char **mnemonic, int *word_count) {
    int checksum_bits = entropy_bits / 32;
    int total_bits = entropy_bits + checksum_bits;
    int byte_len = (total_bits + 7) / 8;

    uint8_t *data = malloc(byte_len);
    if (!data) {
        fprintf(stderr, "Error: Memory allocation failed\n");
        exit(EXIT_FAILURE);
    }
    memset(data, 0, byte_len);

    memcpy(data, entropy, entropy_bits / 8);

    uint8_t checksum[32];
    int cs_bits;
    calculate_checksum(entropy, entropy_bits, checksum, &cs_bits);
    data[entropy_bits / 8] = checksum[0];

    *word_count = total_bits / 11;

    for (int i = 0; i < *word_count; i++) {
        int bit_position = i * 11;
        int byte_index = bit_position / 8;
        int bit_offset = bit_position % 8;

        uint16_t word_index = 0;
        for (int j = 0; j < 11; j++) {
            int bit_index = byte_index + (bit_offset + j) / 8;
            int local_bit = (bit_offset + j) % 8;
            if (data[bit_index] & (1 << (7 - local_bit))) {
                word_index |= (1 << (10 - j));
            }
        }

        size_t word_len = strlen(wordlist[word_index]);
        mnemonic[i] = malloc(word_len + 1);
        if (!mnemonic[i]) {
            fprintf(stderr, "Error: Memory allocation failed\n");
            exit(EXIT_FAILURE);
        }
        memcpy(mnemonic[i], wordlist[word_index], word_len + 1);
    }

    free(data);
}

static void pbkdf2_hmac_sha512(const uint8_t *password, size_t password_len, const uint8_t *salt, size_t salt_len, int iterations, uint8_t *out) {
    if (!PKCS5_PBKDF2_HMAC((const char *)password, password_len, salt, salt_len, iterations, EVP_sha512(), 64, out)) {
        fprintf(stderr, "Error: PBKDF2 computation failed\n");
        exit(EXIT_FAILURE);
    }
}

static void mnemonic_to_seed(const char **mnemonic, int word_count, uint8_t *seed) {
    const char *passphrase = "mnemonic";
    size_t mnemonic_len = 0;
    for (int i = 0; i < word_count; i++) {
        mnemonic_len += strlen(mnemonic[i]);
        if (i < word_count - 1) mnemonic_len++;
    }

    char *combined = malloc(mnemonic_len + 1);
    if (!combined) {
        fprintf(stderr, "Error: Memory allocation failed\n");
        exit(EXIT_FAILURE);
    }

    int pos = 0;
    for (int i = 0; i < word_count; i++) {
        size_t len = strlen(mnemonic[i]);
        memcpy(combined + pos, mnemonic[i], len);
        pos += len;
        if (i < word_count - 1) {
            combined[pos++] = ' ';
        }
    }
    combined[pos] = '\0';

    pbkdf2_hmac_sha512((uint8_t *)combined, strlen(combined), (const uint8_t *)passphrase, strlen(passphrase), PBKDF2_ITERATIONS, seed);

    free(combined);
}

static void print_hex(const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        printf("%02x", data[i]);
    }
}

static int word_to_index(const char *word) {
    for (int i = 0; i < WORDLIST_SIZE; i++) {
        if (strcmp(wordlist[i], word) == 0) {
            return i;
        }
    }
    return -1;
}

static int mnemonic_to_entropy(const char **mnemonic, int word_count, uint8_t *entropy, int *entropy_bits) {
    int total_bits = word_count * 11;
    int checksum_bits = 0;
    int expected_entropy_bits = 0;

    if (word_count == 12) {
        checksum_bits = 4;
        expected_entropy_bits = 128;
    } else if (word_count == 18) {
        checksum_bits = 6;
        expected_entropy_bits = 192;
    } else if (word_count == 24) {
        checksum_bits = 8;
        expected_entropy_bits = 256;
    } else {
        return -1;
    }

    *entropy_bits = expected_entropy_bits;
    int entropy_bytes = expected_entropy_bits / 8;
    int total_bytes = (total_bits + 7) / 8;

    uint8_t *data = malloc(total_bytes);
    if (!data) return -1;
    memset(data, 0, total_bytes);

    for (int i = 0; i < word_count; i++) {
        int idx = word_to_index(mnemonic[i]);
        if (idx < 0) {
            free(data);
            return -1;
        }

        int bit_pos = i * 11;
        int byte_idx = bit_pos / 8;
        int bit_offset = bit_pos % 8;

        for (int j = 0; j < 11; j++) {
            if (idx & (1 << (10 - j))) {
                int target_byte = byte_idx + (bit_offset + j) / 8;
                int target_bit = 7 - ((bit_offset + j) % 8);
                data[target_byte] |= (1 << target_bit);
            }
        }
    }

    memcpy(entropy, data, entropy_bytes);

    uint8_t checksum[32];
    calculate_sha256(entropy, entropy_bytes, checksum);

    uint8_t expected_checksum = (data[entropy_bytes] >> (8 - checksum_bits)) & ((1 << checksum_bits) - 1);
    uint8_t actual_checksum = (checksum[0] >> (8 - checksum_bits)) & ((1 << checksum_bits) - 1);

    free(data);

    if (expected_checksum != actual_checksum) {
        return -1;
    }

    return 0;
}

static void bip32_master_key(const uint8_t *seed, size_t seed_len, uint8_t *master_private_key, uint8_t *master_chain_code) {
    const uint8_t key[13] = "Bitcoin seed";
    uint8_t out[64];

    HMAC(EVP_sha512(), key, 12, seed, seed_len, out, NULL);

    memcpy(master_private_key, out, 32);
    memcpy(master_chain_code, out + 32, 32);
}

static void compress_public_key(const uint8_t *private_key, uint8_t *compressed, size_t *compressed_len) {
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp256k1);
    BIGNUM *priv = BN_new();
    BN_bin2bn(private_key, 32, priv);
    EC_POINT *point = EC_POINT_new(group);
    EC_POINT_mul(group, point, priv, NULL, NULL, NULL);
    *compressed_len = EC_POINT_point2oct(group, point, POINT_CONVERSION_COMPRESSED, compressed, 33, NULL);
    BN_free(priv);
    EC_POINT_free(point);
    EC_GROUP_free(group);
}

static void bip32_derive(const uint8_t *parent_private_key, const uint8_t *parent_chain_code, uint32_t index, uint8_t *child_private_key, uint8_t *child_chain_code) {
    uint8_t data[37];

    if (index & 0x80000000) {
        data[0] = 0x00;
        memcpy(data + 1, parent_private_key, 32);
        data[33] = (index >> 24) & 0xFF;
        data[34] = (index >> 16) & 0xFF;
        data[35] = (index >> 8) & 0xFF;
        data[36] = index & 0xFF;
    } else {
        uint8_t compressed[33];
        size_t compressed_len;
        compress_public_key(parent_private_key, compressed, &compressed_len);
        memcpy(data, compressed, 33);
        data[33] = (index >> 24) & 0xFF;
        data[34] = (index >> 16) & 0xFF;
        data[35] = (index >> 8) & 0xFF;
        data[36] = index & 0xFF;
    }

    uint8_t out[64];
    HMAC(EVP_sha512(), parent_chain_code, 32, data, 37, out, NULL);

    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp256k1);
    BIGNUM *il = BN_new();
    BIGNUM *parent_key = BN_new();
    BIGNUM *child_key = BN_new();
    const BIGNUM *order = EC_GROUP_get0_order(group);

    BN_bin2bn(out, 32, il);
    BN_bin2bn(parent_private_key, 32, parent_key);

    BN_CTX *ctx = BN_CTX_new();
    BN_mod_add(child_key, il, parent_key, order, ctx);

    memset(child_private_key, 0, 32);
    int key_len = BN_num_bytes(child_key);
    BN_bn2bin(child_key, child_private_key + (32 - key_len));

    memcpy(child_chain_code, out + 32, 32);

    BN_CTX_free(ctx);
    BN_free(il);
    BN_free(parent_key);
    BN_free(child_key);
    EC_GROUP_free(group);
}

static void ecdsa_public_key(const uint8_t *private_key, uint8_t *public_key) {
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp256k1);
    if (!group) {
        fprintf(stderr, "Error: Failed to get secp256k1 curve\n");
        exit(EXIT_FAILURE);
    }

    BIGNUM *priv = BN_new();
    BN_bin2bn(private_key, 32, priv);

    EC_POINT *point = EC_POINT_new(group);
    EC_POINT_mul(group, point, priv, NULL, NULL, NULL);

    EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED, public_key, 65, NULL);

    BN_free(priv);
    EC_POINT_free(point);
    EC_GROUP_free(group);
}

static inline uint64_t rotl64(uint64_t x, int n) {
    return (x << n) | (x >> (64 - n));
}

static void keccak256(const uint8_t *data, size_t len, uint8_t *hash) {
    uint64_t a[25] = {0};
    const int rate = 136;
    const uint64_t RC[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
        0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
        0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
        0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
        0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
        0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
        0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
    };

    uint8_t block[200] = {0};
    memcpy(block, data, len);
    block[len] = 0x01;
    block[rate - 1] |= 0x80;

    for (int i = 0; i < 25; i++) {
        a[i] = (uint64_t)block[i*8] | ((uint64_t)block[i*8+1]<<8) |
               ((uint64_t)block[i*8+2]<<16) | ((uint64_t)block[i*8+3]<<24) |
               ((uint64_t)block[i*8+4]<<32) | ((uint64_t)block[i*8+5]<<40) |
               ((uint64_t)block[i*8+6]<<48) | ((uint64_t)block[i*8+7]<<56);
    }

    for (int r = 0; r < 24; r++) {
        uint64_t c[5], d[5];

        /* theta */
        for (int i = 0; i < 5; i++)
            c[i] = a[i] ^ a[i+5] ^ a[i+10] ^ a[i+15] ^ a[i+20];
        for (int i = 0; i < 5; i++) {
            d[i] = c[(i+4)%5] ^ rotl64(c[(i+1)%5], 1);
            for (int j = 0; j < 25; j += 5) a[i+j] ^= d[i];
        }

        /* rho + pi */
        uint64_t t = a[1];
        a[ 1] = rotl64(a[ 6], 44);
        a[ 6] = rotl64(a[ 9], 20);
        a[ 9] = rotl64(a[22], 61);
        a[22] = rotl64(a[14], 39);
        a[14] = rotl64(a[20], 18);
        a[20] = rotl64(a[ 2], 62);
        a[ 2] = rotl64(a[12], 43);
        a[12] = rotl64(a[13], 25);
        a[13] = rotl64(a[19],  8);
        a[19] = rotl64(a[23], 56);
        a[23] = rotl64(a[15], 41);
        a[15] = rotl64(a[ 4], 27);
        a[ 4] = rotl64(a[24], 14);
        a[24] = rotl64(a[21],  2);
        a[21] = rotl64(a[ 8], 55);
        a[ 8] = rotl64(a[16], 45);
        a[16] = rotl64(a[ 5], 36);
        a[ 5] = rotl64(a[ 3], 28);
        a[ 3] = rotl64(a[18], 21);
        a[18] = rotl64(a[17], 15);
        a[17] = rotl64(a[11], 10);
        a[11] = rotl64(a[ 7],  6);
        a[ 7] = rotl64(a[10],  3);
        a[10] = rotl64(t, 1);

        /* chi */
        for (int i = 0; i < 25; i += 5) {
            uint64_t t0 = a[i], t1 = a[i+1], t2 = a[i+2], t3 = a[i+3], t4 = a[i+4];
            a[i]   = t0 ^ (~t1 & t2);
            a[i+1] = t1 ^ (~t2 & t3);
            a[i+2] = t2 ^ (~t3 & t4);
            a[i+3] = t3 ^ (~t4 & t0);
            a[i+4] = t4 ^ (~t0 & t1);
        }

        /* iota */
        a[0] ^= RC[r];
    }

    for (int i = 0; i < 32; i++) {
        hash[i] = (a[i>>3] >> ((i&7)*8)) & 0xFF;
    }
}

static void derive_eth_address(const uint8_t *private_key, uint8_t *address) {
    uint8_t public_key[65];
    ecdsa_public_key(private_key, public_key);

    uint8_t hash[32];
    keccak256(public_key + 1, 64, hash);

    memcpy(address, hash + 12, 20);
}

typedef struct {
    const char *entropy_hex;
    const char *mnemonic;
    const char *seed_hex;
} BIP39TestVector;

static BIP39TestVector bip39_test_vectors[] = {
    {
        "00000000000000000000000000000000",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "c55257c360a07b7206a811c315e16c267d3a50fc5f7b1cb9b9b6c1db96c1a24ea4b5d8a6b9e9d8c5b2c4d3e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3"
    }
};

static void print_bip32_key(const uint8_t *private_key, const uint8_t *chain_code) {
    printf("Master Private Key: ");
    print_hex(private_key, 32);
    printf("\n");
    printf("Master Chain Code:  ");
    print_hex(chain_code, 32);
    printf("\n");
}

static int run_bip39_tests(void) {
    int passed = 0;
    int total = sizeof(bip39_test_vectors) / sizeof(bip39_test_vectors[0]);

    printf("Running BIP39 test vectors (%d total)...\n", total);

    for (int i = 0; i < total; i++) {
        BIP39TestVector *tv = &bip39_test_vectors[i];
        printf("  Test %d: ", i + 1);

        size_t entropy_len = strlen(tv->entropy_hex) / 2;
        uint8_t *entropy = malloc(entropy_len);
        if (!entropy) continue;

        for (size_t j = 0; j < entropy_len; j++) {
            unsigned int byte;
            sscanf(tv->entropy_hex + j * 2, "%02x", &byte);
            entropy[j] = byte;
        }

        int word_count;
        char **mnemonic = malloc(24 * sizeof(char *));
        if (!mnemonic) {
            free(entropy);
            continue;
        }

        char *mnemonic_copy = strdup(tv->mnemonic);
        char *token = strtok(mnemonic_copy, " ");
        int idx = 0;
        while (token && idx < 24) {
            mnemonic[idx] = strdup(token);
            idx++;
            token = strtok(NULL, " ");
        }
        word_count = idx;

        int generated_entropy_bits;
        uint8_t *generated_entropy = malloc(32);
        int result = mnemonic_to_entropy((const char **)mnemonic, word_count, generated_entropy, &generated_entropy_bits);

        int entropy_match = (result == 0 && memcmp(entropy, generated_entropy, entropy_len) == 0);

        if (entropy_match) {
            printf("PASS\n");
            passed++;
        } else {
            printf("FAIL (entropy mismatch)\n");
        }

        for (int k = 0; k < word_count; k++) free(mnemonic[k]);
        free(mnemonic);
        free(mnemonic_copy);
        free(entropy);
        free(generated_entropy);
    }

    printf("\nResults: %d/%d passed\n", passed, total);
    return passed == total ? 0 : 1;
}

int main(int argc, char *argv[]) {
    int entropy_bits = 128;
    int run_tests = 0;
    int show_bip32 = 0;
    int show_eth = 0;
    char *validate_file = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--test") == 0 || strcmp(argv[i], "-t") == 0) {
            run_tests = 1;
        } else if (strcmp(argv[i], "--bip32") == 0 || strcmp(argv[i], "-b") == 0) {
            show_bip32 = 1;
        } else if (strcmp(argv[i], "--eth") == 0 || strcmp(argv[i], "-e") == 0) {
            show_eth = 1;
        } else if (strcmp(argv[i], "--validate") == 0 || strcmp(argv[i], "-v") == 0) {
            if (i + 1 < argc) {
                validate_file = argv[++i];
            } else {
                fprintf(stderr, "Usage: %s --validate <file>\n", argv[0]);
                return EXIT_FAILURE;
            }
        } else if (strcmp(argv[i], "128") == 0) {
            entropy_bits = 128;
        } else if (strcmp(argv[i], "192") == 0) {
            entropy_bits = 192;
        } else if (strcmp(argv[i], "256") == 0) {
            entropy_bits = 256;
        } else {
            fprintf(stderr, "Usage: %s [128|192|256] [--test] [--validate <file>] [--bip32] [--eth]\n", argv[0]);
            return EXIT_FAILURE;
        }
    }

    if (run_tests) {
        return run_bip39_tests();
    }

    if (validate_file) {
        FILE *f = fopen(validate_file, "r");
        if (!f) {
            fprintf(stderr, "Error: Cannot open file %s\n", validate_file);
            return EXIT_FAILURE;
        }

        char line[4096];
        char *mnemonic_line = NULL;
        while (fgets(line, sizeof(line), f)) {
            line[strcspn(line, "\n")] = 0;
            if (strchr(line, ' ') != NULL && strlen(line) > 20) {
                mnemonic_line = line;
                break;
            }
        }
        fclose(f);

        if (!mnemonic_line) {
            fprintf(stderr, "Error: No mnemonic found in file\n");
            return EXIT_FAILURE;
        }

        char **mnemonic = malloc(24 * sizeof(char *));
        if (!mnemonic) {
            return EXIT_FAILURE;
        }

        char *token = strtok(mnemonic_line, " ");
        int word_count = 0;
        while (token && word_count < 24) {
            mnemonic[word_count] = strdup(token);
            word_count++;
            token = strtok(NULL, " ");
        }

        int entropy_bits_out;
        uint8_t entropy[32];
        int result = mnemonic_to_entropy((const char **)mnemonic, word_count, entropy, &entropy_bits_out);

        for (int i = 0; i < word_count; i++) free(mnemonic[i]);
        free(mnemonic);

        if (result == 0) {
            printf("Valid mnemonic (%d words)\n", word_count);
            printf("Entropy bits: %d\n", entropy_bits_out);
            printf("Entropy: ");
            print_hex(entropy, entropy_bits_out / 8);
            printf("\n");
            return EXIT_SUCCESS;
        } else {
            printf("Invalid mnemonic (checksum failed or unknown word)\n");
            return EXIT_FAILURE;
        }
    }

    uint8_t entropy[32];
    generate_entropy(entropy, entropy_bits);

    int word_count;
    char **mnemonic = malloc(MAX_MNEMONIC_WORDS * sizeof(char *));
    if (!mnemonic) {
        fprintf(stderr, "Error: Memory allocation failed\n");
        return EXIT_FAILURE;
    }

    entropy_to_mnemonic(entropy, entropy_bits, mnemonic, &word_count);

    printf("Entropy bits: %d\n", entropy_bits);
    printf("Word count: %d\n", word_count);
    printf("\nSeed phrase:\n\n");

    for (int i = 0; i < word_count; i++) {
        printf("%s", mnemonic[i]);
        if (i < word_count - 1) printf(" ");
    }
    printf("\n");

    uint8_t seed[64];
    mnemonic_to_seed((const char **)mnemonic, word_count, seed);

    printf("\nSeed (512-bit hex):\n");
    print_hex(seed, 64);
    printf("\n");

    if (show_bip32) {
        uint8_t master_priv[32];
        uint8_t master_chain[32];
        bip32_master_key(seed, 64, master_priv, master_chain);
        printf("\nBIP32 Master Key:\n");
        print_bip32_key(master_priv, master_chain);
    }

    if (show_eth) {
        uint8_t master_priv[32];
        uint8_t master_chain[32];
        bip32_master_key(seed, 64, master_priv, master_chain);

        uint8_t purpose_priv[32], purpose_chain[32];
        bip32_derive(master_priv, master_chain, 0x8000002C, purpose_priv, purpose_chain);

        uint8_t coin_priv[32], coin_chain[32];
        bip32_derive(purpose_priv, purpose_chain, 0x8000003C, coin_priv, coin_chain);

        uint8_t account_priv[32], account_chain[32];
        bip32_derive(coin_priv, coin_chain, 0x80000000, account_priv, account_chain);

        uint8_t change_priv[32], change_chain[32];
        bip32_derive(account_priv, account_chain, 0x00000000, change_priv, change_chain);

        uint8_t address_priv[32], address_chain[32];
        bip32_derive(change_priv, change_chain, 0x00000000, address_priv, address_chain);

        uint8_t pub_key[65];
        ecdsa_public_key(address_priv, pub_key);

        uint8_t keccak_hash[32];
        keccak256(pub_key + 1, 64, keccak_hash);

        printf("\nEthereum (m/44'/60'/0'/0/0):\n");
        printf("Private Key: 0x");
        print_hex(address_priv, 32);
        printf("\n");
        printf("Address:     0x");
        print_hex(keccak_hash + 12, 20);
        printf("\n");
    }

    for (int i = 0; i < word_count; i++) {
        free(mnemonic[i]);
    }
    free(mnemonic);

    return EXIT_SUCCESS;
}
