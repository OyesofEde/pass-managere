grid = 9
center = 4
radius = 4

for y in range(9):
    for x in range(9):
        distance_squared = (x - center)**2 + (y - center)**2
        if distance_squared == radius**2:
            print("*",end="")
        else:
            print(" ", end="")
    print()