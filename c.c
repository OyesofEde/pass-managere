#include <stdio.h>

struct Point {
    int x;
    int y;
};

int main() {
    struct Point p1 = {10, 20};
    struct Point *ptr = &p1; // A pointer holding the address of p1

    // Using the arrow operator to access members via the pointer
    ptr->x = 30; 
    ptr->y = 40;

    // This is EXACTLY equivalent to writing:
    // (*ptr).x = 30;
    // (*ptr).y = 40;

    printf("Coords: %d, %d\n", ptr->x, ptr->y);
    return 0;
}
