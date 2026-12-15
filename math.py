size = 10

for y in range(size):
    for x in range(size):
        if y == x or x+y == size - 1 or y == size//2:
            print("*", end="")
        else:
            print(" ", end="")
    print()