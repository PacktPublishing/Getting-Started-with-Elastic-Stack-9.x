# Chapter 12 – Agent Builder text

The tool descriptions, agent instructions, skill and ES|QL query from the chapter, ready to paste into Kibana. Follow the chapter for where each one goes.

## Tool: `search_songs` (Index search, target pattern `songs_semantic`)

Description:

```text
Searches the music catalog for songs by title, artist, album, genre, or year. Use for any question about finding or comparing songs.
```

## Agent: `music-catalog-agent`

Custom Instructions:

```text
You help users discover and compare songs in our music catalog.
- Answer using the search_songs tool. Prefer meaning over exact keyword matches: a request for "upbeat summer songs" should return songs that feel that way, not only songs with those words in the title.
- When a user asks "what else sounds like X", search for the qualities of X (mood, energy, theme) rather than the title string.
- If a question is not about discovering or comparing music, say that this assistant only covers the music catalog. Do not answer from general knowledge.
- Keep answers short. List songs as "Title - Artist" with a one-line reason.
```

When you attach the MusicBrainz MCP tools, add this line to the instructions:

```text
- For questions about an artist, such as where they are from or what genres they play, use the MusicBrainz tools, and say that the answer comes from MusicBrainz.
```

## Tool: `find_similar_songs` (ES|QL)

Query:

```esql
FROM songs_semantic
| WHERE MATCH(genre, ?genre) AND artist.keyword != ?artist
| EVAL year_gap = ABS(year - ?year)
| SORT year_gap ASC, title.keyword ASC
| KEEP title, artist, year, genre
| LIMIT 5
```

Change the Type of `year` to `integer` in the ES|QL Parameters table.

Description:

```text
Finds songs by other artists that share a genre with a given song, closest in release year first. Use for recommendations once you know the song's artist, genre, and year.
```

## Skill: `songs-like-this`

Name: Songs Like This

Description: Recommends songs similar to a song the user likes. Use for any request for song recommendations, including when the user hasn't named a song yet.

Instructions:

```markdown
- If the user asks for a recommendation without naming a song, ask which song they have in mind. Don't search or recommend until they answer.
- When the user names a song they like:
  1. Use `search_songs` to look up that song's `artist`, `genre`, and `year`.
  2. Use `search_songs` to find other songs by the same artist.
  3. Use `find_similar_songs` with one of the song's genres, its artist, and its year, to find songs by other artists.
  4. Recommend songs from both searches.
```

Under **Advanced options**, associate the `search_songs` and `find_similar_songs` tools.
