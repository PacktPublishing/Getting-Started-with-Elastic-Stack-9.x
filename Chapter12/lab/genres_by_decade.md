# Chapter 12 lab: genres_by_decade descriptions

Reference descriptions for the ES|QL tool in exercise 2 of the Chapter 12 lab exercises. Write your own first, then compare.

Tested on Elastic 9.4.2 with Agent Builder and the Music Catalog Agent from the chapter, using six models through the Elastic Inference Service: Elastic's default LLM, NVIDIA Nemotron 3 Nano, NVIDIA Nemotron 3.5 Lightning, Z.ai GLM 5.2, Moonshot Kimi K3, and Qwen 3.8.

## Tool

- **Tool ID**: `genres_by_decade`
- **Type**: ES|QL

```
FROM songs_semantic
| WHERE year >= ?from_year AND year < ?from_year + 10
| STATS songs = COUNT(*) BY genre
| SORT songs DESC
| LIMIT 5
```

**Description**:

```
Returns the five most common genres, with song counts, for songs in the music catalog released in one decade. Use for questions about which genres were most common or popular in a decade, such as 'the 80s' or 'the 1990s'. Covers whole decades only. Don't use it to find individual songs.
```

## Parameter

- **Name**: `from_year`
- **Type**: integer

**Description**:

```
The first year of the decade, as a four-digit year ending in 0: 1980 for the 1980s, "the 80s", or any year from 1980 to 1989.
```

## Why these descriptions are written this way

- **The parameter description does the most work.** It tells the model to turn "the 80s", "the nineties", or "around 1985" into the first year of the decade. Without it, one of the smaller models answered "the late 70s" with a second call for 1975, which counts 1975–1984 instead of a decade.
- **"Covers whole decades only"** tells the model what the tool can't do. An earlier version said "for a span of several decades, call it once per decade", and four of the six models then answered "How did the most common genres change between the 1980s and the 2000s?" with an extra call for the 1990s.
- **"Don't use it to find individual songs"** keeps requests such as "find me upbeat songs about summer" on `search_songs`. Every model chose correctly.

Some models still follow up a question such as "the late 70s" with a `search_songs` call to narrow it to 1977–1979. That's the model being thorough because it knows the tool covers whole decades only, not a wrong call.

## Checking your own descriptions

Ask the agent a few phrasings in new chats, and check the tool call in the reasoning each time:

| Question | Expected call |
|---|---|
| `Which genres were most common in the 1980s?` | `from_year` 1980 |
| `What genres were big in the 80s?` | `from_year` 1980 |
| `What was the most popular genre around 1985?` | `from_year` 1980 |
| `Which genres dominate the late 70s in the catalog?` | `from_year` 1970 |
| `How did the most common genres change between the 1980s and the 2000s?` | `from_year` 1980 and 2000 |
| `Find me upbeat songs about summer` | `search_songs`, not this tool |

Answers can vary between models and runs. The tool call is what to check.
