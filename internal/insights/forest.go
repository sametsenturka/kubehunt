package insights

import (
	"math"
	"math/rand/v2"
	"sort"
)

const (
	treeCount  = 200
	sampleSize = 256
	// The seed is fixed so that the same cluster state gives the same result.
	seed = 0x6b756265
)

// forest is an Isolation Forest (Liu, Ting, and Zhou, 2008). Unusual points
// are separated by fewer random splits than common ones.
type forest struct {
	trees     []*node
	normalize float64
}

type node struct {
	feature     int
	split       float64
	left, right *node
	size        int
}

func train(samples [][]float64) *forest {
	random := rand.New(rand.NewPCG(seed, uint64(len(samples))))
	size := min(sampleSize, len(samples))
	depth := int(math.Ceil(math.Log2(float64(max(2, size)))))
	result := &forest{normalize: averagePath(size)}
	for range treeCount {
		order := random.Perm(len(samples))[:size]
		chosen := make([][]float64, size)
		for index, position := range order {
			chosen[index] = samples[position]
		}
		result.trees = append(result.trees, grow(chosen, depth, random))
	}
	return result
}

func grow(samples [][]float64, depth int, random *rand.Rand) *node {
	result := &node{size: len(samples)}
	if depth == 0 || len(samples) <= 1 {
		return result
	}
	// Only features that still vary can separate the samples.
	var candidates []int
	var lows, highs []float64
	for feature := range samples[0] {
		low, high := samples[0][feature], samples[0][feature]
		for _, sample := range samples {
			low, high = min(low, sample[feature]), max(high, sample[feature])
		}
		if high > low {
			candidates, lows, highs = append(candidates, feature), append(lows, low), append(highs, high)
		}
	}
	if len(candidates) == 0 {
		return result
	}
	choice := random.IntN(len(candidates))
	result.feature = candidates[choice]
	result.split = lows[choice] + random.Float64()*(highs[choice]-lows[choice])
	var left, right [][]float64
	for _, sample := range samples {
		if sample[result.feature] <= result.split {
			left = append(left, sample)
		} else {
			right = append(right, sample)
		}
	}
	if len(left) == 0 || len(right) == 0 {
		return result
	}
	result.left, result.right = grow(left, depth-1, random), grow(right, depth-1, random)
	return result
}

// score returns a value from 0 to 1. Values near 0.5 or below are ordinary.
func (model *forest) score(sample []float64) float64 {
	total := 0.0
	for _, tree := range model.trees {
		length := 0.0
		current := tree
		for current.left != nil {
			length++
			if sample[current.feature] <= current.split {
				current = current.left
			} else {
				current = current.right
			}
		}
		total += length + averagePath(current.size)
	}
	if model.normalize == 0 {
		return 0
	}
	return math.Pow(2, -total/float64(len(model.trees))/model.normalize)
}

// averagePath is the expected depth of an unsuccessful binary search.
func averagePath(size int) float64 {
	switch {
	case size <= 1:
		return 0
	case size == 2:
		return 1
	}
	count := float64(size)
	return 2*(math.Log(count-1)+0.5772156649015329) - 2*(count-1)/count
}

func median(values []float64) float64 {
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	middle := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return sorted[middle]
	}
	return (sorted[middle-1] + sorted[middle]) / 2
}
